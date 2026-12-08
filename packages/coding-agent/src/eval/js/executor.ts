import {
	type ArtifactAllocator,
	DEFAULT_MAX_BYTES,
	OutputSink,
	type OutputSummary,
} from "../../tools/streaming-output";
import type { ToolSession } from "../../tools";
import { formatTimeoutNotice } from "../../tools/details/bash";
import { PAGE_ONLY_GLOBAL_RE } from "../../tools/browser/tab-protocol";
import {
	resolveOutputMaxColumns,
	resolveOutputSinkArtifactMaxBytes,
	resolveOutputSinkHeadBytes,
	resolveOutputSinkSpillThreshold,
} from "../../tools/output-meta";
import { isEvalTimeoutControlEvent, withBridgeTimeoutPause } from "../bridge-timeout";
import { DisplayOutputCollector, type EvalCellResult } from "../executor-base";
import { createKernelResetStatusEvent, formatKernelLossNotice } from "../kernel-reset";
import {
	executeInVmContext,
	hasLiveVmContext,
	pendingJsRecreationNotices,
	sessionGenerations,
} from "./context-manager";
import { formatCellError } from "./error-text";
import { installJsPackages } from "./package-installer";
import type { JsPackageEnvironmentMode } from "./package-installer";
import type { JsStatusEvent } from "./shared/types";

import { cfgEvalAutoProvision } from "../settings";

export interface JsExecutorOptions {
	cwd?: string;
	timeoutMs?: number;
	deadlineMs?: number;
	/**
	 * Runtime-work budget (ms). Used for worker cold-start headroom and
	 * timeout-annotation text when the caller drives cancellation via the eval
	 * watchdog `signal` instead of `deadlineMs`/`timeoutMs`. Never arms a timer.
	 */
	idleTimeoutMs?: number;
	onChunk?: (chunk: string) => Promise<void> | void;
	onStatus?: (event: JsStatusEvent) => void;
	/** Shows the user `out://` replies of the cell's bridged tool calls; absent, those calls are refused. */
	onReply?: (text: string) => void;
	signal?: AbortSignal;
	sessionId: string;
	parentToolCallId?: string;
	/** Logical owner identifier; scopes retained-worker cleanup. */
	kernelOwnerId?: string;
	reset?: boolean;
	sessionFile?: string;
	/** Absolute source path for file-backed cells. */
	filename?: string;
	/** Explicit package requirements reconciled before cell execution. */
	packages?: string[];
	/** Package target. Repository mutation requires explicit project selection. */
	environment?: JsPackageEnvironmentMode;
	allocateArtifact?: ArtifactAllocator;
	session: ToolSession;
	/** On-disk roots the helpers substitute for internal-URL schemes (e.g. `local://`). */
	localRoots?: Record<string, string>;
}

const JS_REFERENCE_ERROR_PATTERNS: readonly RegExp[] = [
	/^Can't find variable:\s*([A-Za-z_$][\w$]*)$/,
	/^([A-Za-z_$][\w$]*) is not defined$/,
	/^Cannot access '([A-Za-z_$][\w$]*)' before initialization\.?$/,
	/^Assignment to undeclared variable\s+([A-Za-z_$][\w$]*)\.?$/,
];

function extractJsReferenceErrorDiagnostic(
	error: unknown,
): { missingNames: string[]; recoveryGuidance: string; formattedSuffix: string } | undefined {
	if (!(error instanceof Error)) return undefined;
	const isReferenceError =
		error.name === "ReferenceError" || (typeof error.stack === "string" && /^\s*ReferenceError:/m.test(error.stack));
	if (!isReferenceError) return undefined;

	const cleaned = error.message
		.replace(/^Unhandled rejection \(missing await\?\):\s*/, "")
		.replace(/^ReferenceError:\s*/, "")
		.trim();
	const missingNames: string[] = [];
	for (const pattern of JS_REFERENCE_ERROR_PATTERNS) {
		const match = pattern.exec(cleaned);
		if (match?.[1]) {
			missingNames.push(match[1]);
			break;
		}
	}
	const recoveryGuidance =
		"Define or import the missing binding explicitly in this cell before referencing it; " +
		"alive JS worker status, handoff summaries, or statements after an earlier exception do not establish bindings. " +
		"Audit partial side effects before re-running setup.";
	const lines: string[] = [];
	if (missingNames.length > 0) {
		lines.push(`Missing names: ${missingNames.join(", ")}`);
	}
	lines.push("Observed namespace names: unverified (probe with typeof before referencing prior bindings)");
	lines.push(`Recovery: ${recoveryGuidance}`);
	return {
		missingNames,
		recoveryGuidance,
		formattedSuffix: lines.join("\n"),
	};
}

function getExecutionTimeoutMs(options: Pick<JsExecutorOptions, "deadlineMs" | "timeoutMs">): number | undefined {
	if (options.deadlineMs !== undefined) {
		return Math.max(1, options.deadlineMs - Date.now());
	}
	return options.timeoutMs;
}

function isTimeoutReason(reason: unknown): boolean {
	return (
		(reason instanceof DOMException && reason.name === "TimeoutError") ||
		(reason instanceof Error && reason.name === "TimeoutError")
	);
}

const JS_PACKAGE_INSTALL_TIMEOUT_MS = 10 * 60_000;

function formatJsTimeoutAnnotation(timeoutMs: number | undefined): string {
	// Timeout cancellation force-kills the worker (the only way to interrupt
	// synchronous user code), which discards the persistent VM state. Say so,
	// or the model will keep referencing variables that no longer exist.
	return `${formatTimeoutNotice(timeoutMs)}; JS worker killed, state gone`;
}

function formatPackageInstallTimeoutAnnotation(installDeadlineReached: boolean): string {
	const timing = installDeadlineReached
		? `timed out after ${Math.round(JS_PACKAGE_INSTALL_TIMEOUT_MS / 1000)}s`
		: "cut off by the cell timeout";
	return `package install ${timing}; JS state kept`;
}

export async function executeJs(code: string, options: JsExecutorOptions): Promise<EvalCellResult> {
	const display = new DisplayOutputCollector();
	const displayOutputs = display.outputs;
	const outputSink = new OutputSink({
		allocateArtifact: options.allocateArtifact,
		spillThreshold: resolveOutputSinkSpillThreshold(options.session.settings),
		headBytes: resolveOutputSinkHeadBytes(options.session.settings),
		artifactMaxBytes: resolveOutputSinkArtifactMaxBytes(options.session.settings),
		maxColumns: resolveOutputMaxColumns(options.session.settings),
		onChunk: chunk => options.onChunk?.(chunk),
	});
	const legacyTimeoutMs = getExecutionTimeoutMs(options);
	let runtimeTimeoutMs = legacyTimeoutMs;
	let timeoutSignal: AbortSignal | undefined;
	let signal: AbortSignal | undefined;
	const packages = options.packages ?? [];
	const packageTimeoutSignal = packages.length > 0 ? AbortSignal.timeout(JS_PACKAGE_INSTALL_TIMEOUT_MS) : undefined;
	const packageSignal = packageTimeoutSignal
		? options.signal
			? AbortSignal.any([options.signal, packageTimeoutSignal])
			: packageTimeoutSignal
		: options.signal;
	let packageWorkComplete = false;
	let runtimeEntered = false;
	const filename = options.filename ?? `js-cell-${crypto.randomUUID()}.js`;
	const cwd = options.cwd ?? options.session.cwd;

	try {
		const installOptions = {
			cwd,
			packages,
			environment: options.environment,
			autoProvision: cfgEvalAutoProvision.get(options.session.settings),
			signal: packageSignal,
		};
		const install =
			packages.length > 0
				? await withBridgeTimeoutPause(options.onStatus, () => installJsPackages(installOptions))
				: await installJsPackages(installOptions);
		packageSignal?.throwIfAborted();
		if (install.summary) outputSink.push(`${install.summary}\n`);
		// Bun's resolver caches node_modules directory listings per process, so a retained
		// worker cannot see packages added after it looked there: restart it to resolve them.
		const restartForInstall = packages.length > 0 && !options.reset && hasLiveVmContext(options.sessionId);
		if (restartForInstall) {
			outputSink.push("[JS worker restarted for new packages; globals cleared]\n");
		}
		packageWorkComplete = true;
		// Start the legacy compute timer only after host-side package work. The
		// eval tool's normal idle watchdog is already paused by the status
		// wrapper above; direct timeoutMs callers need the same semantics.
		runtimeTimeoutMs = options.deadlineMs === undefined ? legacyTimeoutMs : getExecutionTimeoutMs(options);
		timeoutSignal =
			typeof runtimeTimeoutMs === "number" && Number.isFinite(runtimeTimeoutMs) && runtimeTimeoutMs > 0
				? AbortSignal.timeout(runtimeTimeoutMs)
				: undefined;
		signal =
			options.signal && timeoutSignal
				? AbortSignal.any([options.signal, timeoutSignal])
				: (options.signal ?? timeoutSignal);
		signal?.throwIfAborted();
		runtimeEntered = true;
		await executeInVmContext({
			sessionKey: options.sessionId,
			sessionId: options.sessionId,
			ownerId: options.kernelOwnerId,
			cwd,
			session: options.session,
			localRoots: options.localRoots,
			packageRoot: install.environment.packageRoot,
			packageEnvironment: install.environment.description,
			reset: options.reset || restartForInstall,
			code,
			filename,
			timeoutMs: runtimeTimeoutMs ?? options.idleTimeoutMs,
			runState: {
				signal,
				onReply: options.onReply,
				parentToolCallId: options.parentToolCallId,
				onText: chunk => outputSink.push(chunk),
				onDisplay: output => {
					if (output.type === "status") {
						// Timeout-control events drive the eval watchdog only; never
						// store or render them as cell output.
						options.onStatus?.(output.event);
						if (isEvalTimeoutControlEvent(output.event)) return;
					}
					display.push(output);
				},
			},
		});
		const summary = (await outputSink.dump()) as OutputSummary & {
			artifactBytes?: number;
			artifactMaxBytes?: number;
			artifactBudgetExhausted?: boolean;
		};
		return {
			output: summary.output,
			exitCode: 0,
			cancelled: false,
			truncated: summary.truncated,
			artifactId: summary.artifactId,
			artifactBytes: summary.artifactBytes,
			artifactElidedBytes: summary.artifactElidedBytes,
			artifactMaxBytes: summary.artifactMaxBytes,
			artifactBudgetExhausted: summary.artifactBudgetExhausted,
			artifactError: summary.artifactError,
			totalLines: summary.totalLines,
			totalBytes: summary.totalBytes,
			outputLines: summary.outputLines,
			outputBytes: summary.outputBytes,
			displayOutputs,
		};
	} catch (error) {
		const activeSignal = packageWorkComplete ? signal : packageSignal;
		// Every requested cancellation (the caller's signal, the cell timeout, the
		// package-install timeout) aborts `activeSignal`. An error that merely has
		// a cancellation-like name, thrown by the cell's own code, is a failure.
		if (activeSignal?.aborted) {
			const timedOut = packageWorkComplete
				? Boolean(timeoutSignal?.aborted) || isTimeoutReason(options.signal?.reason)
				: isTimeoutReason(packageSignal?.reason);
			if (timedOut) {
				if (runtimeEntered) {
					const genLost = Math.max(1, (sessionGenerations.get(options.sessionId) ?? 2) - 1);
					const lossNotice = formatKernelLossNotice({
						language: "js",
						generation: genLost,
						nextGeneration: genLost + 1,
						kernelKilled: true,
						reason: "timeout",
					});
					const lossEvent = createKernelResetStatusEvent({
						type: "loss",
						language: "js",
						generation: genLost,
						nextGeneration: genLost + 1,
						kernelKilled: true,
						reason: "timeout",
					});
					display.push({ type: "status", event: lossEvent });
					options.onStatus?.(lossEvent);
					const annotation = `${formatJsTimeoutAnnotation(runtimeTimeoutMs ?? options.idleTimeoutMs)}\n${lossNotice}`;
					outputSink.push(`${annotation}\n`);
				} else {
					const annotation = packageWorkComplete
						? "Command timed out before JavaScript execution began. Any existing retained JS worker remains available."
						: formatPackageInstallTimeoutAnnotation(packageTimeoutSignal?.aborted === true);
					outputSink.push(`${annotation}\n`);
				}
			}
			const summary = (await outputSink.dump()) as OutputSummary & {
				artifactBytes?: number;
				artifactMaxBytes?: number;
				artifactBudgetExhausted?: boolean;
			};
			return {
				output: summary.output,
				exitCode: undefined,
				cancelled: true,
				truncated: summary.truncated,
				artifactId: summary.artifactId,
				artifactBytes: summary.artifactBytes,
				artifactElidedBytes: summary.artifactElidedBytes,
				artifactMaxBytes: summary.artifactMaxBytes,
				artifactBudgetExhausted: summary.artifactBudgetExhausted,
				artifactError: summary.artifactError,
				totalLines: summary.totalLines,
				totalBytes: summary.totalBytes,
				outputLines: summary.outputLines,
				outputBytes: summary.outputBytes,
				displayOutputs,
			};
		}
		const rawMessage =
			error instanceof Error
				? formatCellError(error.stack ?? error.message, {
						filename,
						cwd,
						header: Error.prototype.toString.call(error),
					})
				: String(error);
		// The cell's own code reached for a page global (`document.querySelector(…)` written for the page). Checked by
		// name: the worker's error arrives rebuilt as a plain Error carrying it.
		const pageGlobal =
			error instanceof Error && error.name === "ReferenceError" && PAGE_ONLY_GLOBAL_RE.test(error.message);
		const message = pageGlobal
			? `${rawMessage}\nEval code runs in reverse's Bun runtime, not in a page; run page code in a browser tab with tab.evaluate(() => …).`
			: rawMessage;
		const refDiagnostic = pageGlobal ? undefined : extractJsReferenceErrorDiagnostic(error);
		const formattedMessage = refDiagnostic ? `${message}\n${refDiagnostic.formattedSuffix}` : message;
		if (pendingJsRecreationNotices.has(options.sessionId)) {
			const recreation = pendingJsRecreationNotices.get(options.sessionId)!;
			const lossNotice = formatKernelLossNotice({
				language: "js",
				generation: recreation.previousGeneration,
				nextGeneration: recreation.currentGeneration,
				kernelKilled: true,
				reason: "worker_error",
			});
			const lossEvent = createKernelResetStatusEvent({
				type: "loss",
				language: "js",
				generation: recreation.previousGeneration,
				nextGeneration: recreation.currentGeneration,
				kernelKilled: true,
				reason: "worker_error",
			});
			display.push({ type: "status", event: lossEvent });
			options.onStatus?.(lossEvent);
			outputSink.push(`${formattedMessage}\n${lossNotice}`);
		} else {
			outputSink.push(formattedMessage);
		}
		const summary = (await outputSink.dump()) as OutputSummary & {
			artifactBytes?: number;
			artifactMaxBytes?: number;
			artifactBudgetExhausted?: boolean;
		};
		return {
			output: summary.output,
			exitCode: 1,
			cancelled: false,
			truncated: summary.truncated,
			artifactId: summary.artifactId,
			artifactBytes: summary.artifactBytes,
			artifactElidedBytes: summary.artifactElidedBytes,
			artifactMaxBytes: summary.artifactMaxBytes,
			artifactBudgetExhausted: summary.artifactBudgetExhausted,
			artifactError: summary.artifactError,
			totalLines: summary.totalLines,
			totalBytes: summary.totalBytes,
			outputLines: summary.outputLines,
			outputBytes: summary.outputBytes,
			displayOutputs,
			...(refDiagnostic && refDiagnostic.missingNames.length > 0
				? { missingNames: refDiagnostic.missingNames }
				: {}),
			...(refDiagnostic ? { recoveryGuidance: refDiagnostic.recoveryGuidance } : {}),
		};
	} finally {
		await outputSink.dispose();
	}
}
