import * as fs from "node:fs/promises";
import * as path from "node:path";
import type { AgentTool, AgentToolContext, AgentToolResult, ToolApprovalDecision } from "@reverse/agent";
import { type } from "@reverse/reversetype";
import { ToolError } from "./tool-errors";
import { getProjectDir, prompt } from "@reverse/utils";
import { EvidenceStore } from "../evidence/store";
import { checkToolRequirements, type SkillRequirementWhich } from "../extensibility/skill-requirements";
import uiSurfaceCaptureDescription from "../prompts/tools/ui-surface-capture.md" with { type: "text" };
import {
	DEFAULT_WORKSPACE_DIR,
	atomicWriteFile,
	assertWithinPath,
	bindReplicationEvidence,
	deterministicJsonStringify,
	redactSecrets,
	type EvidenceCaseKind,
	type ReplicationArtifactAttachment,
} from "../reverse-workspace";
import { defaultAdbRunner, type AdbRunner } from "./adb-observe";
import type { ToolSession } from "./index";
import { createDefaultBrowserReverseRunner, type BrowserReverseRunner } from "./js-hook-preset";
import { throwIfAborted } from "./tool-errors";

const DEFAULT_WEB_WIDTHS = [1440, 390];
const DEFAULT_WEB_HEIGHT = 900;
const DEFAULT_MAX_STATES = 12;
const MAX_WEB_STATES = 30;
const DEFAULT_SETTLE_MS = 350;
const DEFAULT_TIMEOUT_MS = 45_000;
const MAX_SCREENSHOT_BYTES = 16 * 1024 * 1024;
const MAX_UI_TREE_BYTES = 4 * 1024 * 1024;
const SERIAL_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;

export interface DesktopCaptureResult {
	window: {
		id?: string;
		app?: string;
		title?: string;
		pid?: number;
		bounds?: { x: number; y: number; width: number; height: number };
	};
	screenshotPath?: string;
	screenshotBytes?: Uint8Array;
	axTree?: string;
}

export interface DesktopSurfaceRunner {
	captureWindow(params: {
		app?: string;
		title?: string;
		windowId?: string;
		maxDepth: number;
		timeoutMs: number;
		signal?: AbortSignal;
	}): Promise<DesktopCaptureResult>;
}

export interface UiSurfaceCaptureToolOptions {
	browserRunner?: BrowserReverseRunner;
	desktopRunner?: DesktopSurfaceRunner;
	adbRunner?: AdbRunner;
	which?: SkillRequirementWhich;
}

export interface WebViewportArtifact {
	width: number;
	height: number;
	screenshot_path?: string;
	layout_summary?: Record<string, unknown>;
}

export interface WebStateCaptureEntry {
	index: number;
	trigger_label: string;
	trigger_selector: string;
	screenshot_path?: string;
	changes: Record<string, unknown>;
}

export interface UiSurfaceCaptureDetails {
	action: "capture_web" | "capture_web_states" | "capture_desktop" | "capture_android";
	surface_id: string;
	output_dir: string;
	relative_output_dir: string;
	created_files: string[];
	artifacts: ReplicationArtifactAttachment[];
	evidence_id?: string;
	bound_item_id?: string;
	url?: string;
	viewports?: WebViewportArtifact[];
	states?: WebStateCaptureEntry[];
	window?: DesktopCaptureResult["window"];
	serial?: string;
	activity?: string;
	control_count?: number;
}

const uiSurfaceCaptureSchema = type({
	action: type
		.enumerated("capture_web", "capture_web_states", "capture_desktop", "capture_android")
		.describe(
			"Surface capture mode: capture_web (multi-viewport PNG + design tokens + DOM layout outline + forms/assets/links), capture_web_states (enumerate menus/dialogs/tabs/details and capture before/after screenshots + delta), capture_desktop (native window screenshot + OS Accessibility tree), capture_android (adb screencap + uiautomator XML/JSON control tree + current activity)",
		),
	surface_id: type("string").describe(
		"Stable slug for this page/window/screen (e.g. 'login-page', 'main-window', 'checkout-activity')",
	),
	"workspace_path?": type("string").describe("Workspace directory relative to project root (default '.reverse')"),
	"output_dir?": type("string").describe(
		"Optional custom directory relative to project root (defaults to '<workspace>/blueprint/ui/<surface_id>')",
	),
	// Web options
	"url?": type("string").describe("Target http(s) URL to open or capture (for capture_web / capture_web_states)"),
	"tab_name?": type("string").describe("Existing or new browser tab name (default 'ui-capture')"),
	"widths?": type("number.integer[]").describe(
		"Viewport widths in CSS pixels for capture_web (default [1440, 390], clamped 320..3840)",
	),
	"height?": type("number.integer").describe("Viewport height in CSS pixels (default 900, clamped 320..4000)"),
	"max_states?": type("number.integer").describe(
		"Maximum interactive triggers to expand in capture_web_states (default 12, max 30)",
	),
	"settle_ms?": type("number.integer").describe(
		"Wait time in ms after viewport resize or trigger click (default 350)",
	),
	// Desktop options
	"app?": type("string").describe("Target desktop application name (for capture_desktop)"),
	"title?": type("string").describe("Target desktop window title substring/exact match (for capture_desktop)"),
	"window_id?": type("string").describe("Explicit desktop window ID (for capture_desktop)"),
	"max_depth?": type("number.integer").describe("Maximum Accessibility tree depth for capture_desktop (default 8)"),
	// Android options
	"serial?": type("string").describe("Explicit Android device serial for capture_android"),
	// Evidence & Ledger integration
	"feature?": type("string").describe("Optional business feature slug tagged on EvidenceStore fact"),
	"record_evidence?": type("boolean").describe("Record a Fact entry in EvidenceStore (default true)"),
	"bind_item_id?": type("string").describe(
		"Optional replication_ledger item_id to bind captured evidence & artifacts to",
	),
	"case_kind?": type
		.enumerated("happy_path", "error_or_deny", "edge_or_empty", "state_transition")
		.describe("Scenario case_kind when bind_item_id is supplied (default 'happy_path')"),
	"timeout_ms?": type("number.integer").describe("Capture timeout in ms (default 45000)"),
});

export type UiSurfaceCaptureParams = typeof uiSurfaceCaptureSchema.infer;

function sanitizeSurfaceId(raw: string): string {
	const cleaned = raw
		.trim()
		.toLowerCase()
		.replace(/[^a-z0-9._-]+/g, "-")
		.replace(/^-+|-+$/g, "");
	if (!cleaned) {
		throw new ToolError("'surface_id' must contain at least one alphanumeric character.");
	}
	return cleaned;
}

/**
 * Pure DOM extractor injected via tab.evaluate. Never reads input values, cookies, or storage.
 */
function buildWebCaptureCode(opts: { widths: number[]; height: number; settleMs: number }): string {
	return `
const widths = ${JSON.stringify(opts.widths)};
const height = ${JSON.stringify(opts.height)};
const settleMs = ${JSON.stringify(opts.settleMs)};

async function sleep(ms) {
  return new Promise(r => setTimeout(r, ms));
}

async function extractDomAndTokens() {
  return await tab.evaluate(() => {
    const toHex = (rgb) => {
      if (!rgb || rgb === 'transparent' || rgb === 'rgba(0, 0, 0, 0)') return null;
      const m = rgb.match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)(?:,\\s*([\\d.]+))?\\)/);
      if (!m) return rgb;
      if (m[4] !== undefined && Number(m[4]) === 0) return null;
      return '#' + [m[1], m[2], m[3]].map(v => Number(v).toString(16).padStart(2, '0')).join('');
    };
    const fonts = new Set();
    const fontSizes = new Set();
    const fontWeights = new Set();
    const textColors = new Set();
    const bgColors = new Set();
    const radii = new Set();
    const shadows = new Set();
    const spacings = new Set();
    const cssVars = {};

    const rootStyle = getComputedStyle(document.documentElement);
    for (let i = 0; i < rootStyle.length; i++) {
      const prop = rootStyle[i];
      if (prop && prop.startsWith('--') && Object.keys(cssVars).length < 120) {
        const val = rootStyle.getPropertyValue(prop).trim();
        if (val) cssVars[prop] = val.slice(0, 120);
      }
    }

    const breakpoints = new Set();
    for (const sheet of Array.from(document.styleSheets || [])) {
      try {
        for (const rule of Array.from(sheet.cssRules || [])) {
          if (rule.conditionText && /width/.test(rule.conditionText)) {
            breakpoints.add(rule.conditionText.trim().slice(0, 100));
          }
        }
      } catch {
        // Cross-origin stylesheet
      }
    }

    const landmarks = [];
    const headings = [];
    const controls = [];
    const forms = [];
    const images = [];
    const links = [];

    const visibleElements = Array.from(document.querySelectorAll('*')).slice(0, 1200);
    for (const el of visibleElements) {
      const rect = el.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) continue;
      const cs = getComputedStyle(el);
      if (cs.visibility === 'hidden' || cs.display === 'none' || Number(cs.opacity) === 0) continue;

      if (cs.fontFamily) fonts.add(cs.fontFamily.split(',')[0].replace(/['"]/g, '').trim());
      if (cs.fontSize) fontSizes.add(cs.fontSize);
      if (cs.fontWeight) fontWeights.add(cs.fontWeight);
      const tc = toHex(cs.color);
      if (tc) textColors.add(tc);
      const bg = toHex(cs.backgroundColor);
      if (bg) bgColors.add(bg);
      if (cs.borderRadius && cs.borderRadius !== '0px') radii.add(cs.borderRadius);
      if (cs.boxShadow && cs.boxShadow !== 'none') shadows.add(cs.boxShadow.slice(0, 120));
      if (cs.gap && cs.gap !== 'normal' && cs.gap !== '0px') spacings.add(cs.gap);
      if (cs.paddingTop && cs.paddingTop !== '0px') spacings.add(cs.paddingTop);

      const tag = el.tagName.toLowerCase();
      const box = {
        x: Math.round(rect.x),
        y: Math.round(rect.y),
        w: Math.round(rect.width),
        h: Math.round(rect.height),
      };
      const label = (el.getAttribute('aria-label') || el.textContent || '').trim().replace(/\\s+/g, ' ').slice(0, 80);

      if (['header', 'nav', 'main', 'aside', 'footer', 'section', 'dialog'].includes(tag) || el.getAttribute('role') === 'dialog') {
        if (landmarks.length < 60) {
          landmarks.push({ tag, role: el.getAttribute('role') || undefined, id: el.id || undefined, label: label.slice(0, 60), box });
        }
      }
      if (/^h[1-6]$/.test(tag) && headings.length < 60) {
        headings.push({ tag, text: label, fontSize: cs.fontSize, fontWeight: cs.fontWeight, box });
      }
      if (['button', 'a', 'input', 'select', 'textarea'].includes(tag) || el.getAttribute('role') === 'button' || el.getAttribute('role') === 'tab') {
        if (controls.length < 150) {
          controls.push({
            tag,
            role: el.getAttribute('role') || undefined,
            type: el.getAttribute('type') || undefined,
            name: el.getAttribute('name') || undefined,
            label,
            ariaExpanded: el.getAttribute('aria-expanded') || undefined,
            ariaHaspopup: el.getAttribute('aria-haspopup') || undefined,
            disabled: Boolean(el.disabled || el.getAttribute('aria-disabled') === 'true'),
            box,
          });
        }
      }
      if (tag === 'img' && images.length < 80) {
        images.push({ alt: (el.getAttribute('alt') || '').slice(0, 80), src: (el.getAttribute('src') || '').slice(0, 200), box });
      }
      if (tag === 'a' && links.length < 100) {
        const href = el.getAttribute('href');
        if (href && !href.startsWith('javascript:')) {
          links.push({ text: label.slice(0, 60), href: href.slice(0, 200) });
        }
      }
    }

    for (const form of Array.from(document.querySelectorAll('form')).slice(0, 25)) {
      const fields = Array.from(form.querySelectorAll('input, select, textarea, button')).slice(0, 40).map(f => ({
        tag: f.tagName.toLowerCase(),
        type: f.getAttribute('type') || undefined,
        name: f.getAttribute('name') || undefined,
        placeholder: f.getAttribute('placeholder') || undefined,
        required: f.hasAttribute('required'),
      }));
      forms.push({
        id: form.id || undefined,
        action: form.getAttribute('action') || undefined,
        method: (form.getAttribute('method') || 'get').toUpperCase(),
        fields,
      });
    }

    const stylesheets = Array.from(document.querySelectorAll('link[rel="stylesheet"]')).map(l => l.getAttribute('href')).filter(Boolean).slice(0, 40);
    const scripts = Array.from(document.querySelectorAll('script[src]')).map(s => s.getAttribute('src')).filter(Boolean).slice(0, 40);

    return {
      url: location.href,
      title: document.title,
      viewport: { width: window.innerWidth, height: window.innerHeight, scrollHeight: document.documentElement.scrollHeight },
      tokens: {
        fonts: Array.from(fonts).slice(0, 30),
        fontSizes: Array.from(fontSizes).slice(0, 30),
        fontWeights: Array.from(fontWeights).slice(0, 15),
        textColors: Array.from(textColors).slice(0, 40),
        bgColors: Array.from(bgColors).slice(0, 40),
        radii: Array.from(radii).slice(0, 20),
        shadows: Array.from(shadows).slice(0, 20),
        spacings: Array.from(spacings).slice(0, 30),
        breakpoints: Array.from(breakpoints).slice(0, 25),
        cssVars,
      },
      layout: { landmarks, headings, controls, forms, images, links },
      assets: { stylesheets, scripts },
    };
  });
}

const captures = [];
for (const width of widths) {
  await tab.emulate({ viewport: { width, height } });
  if (settleMs > 0) await sleep(settleMs);
  const shot = await tab.screenshot({ fullPage: true });
  const dom = await extractDomAndTokens();
  captures.push({
    width,
    height,
    screenshotPath: shot && typeof shot === 'object' ? (shot.path || shot.filePath || null) : null,
    dom,
  });
}
return { url: await tab.url(), title: await tab.title(), captures };
`;
}

function buildWebStatesCode(opts: { maxStates: number; settleMs: number }): string {
	return `
const maxStates = ${JSON.stringify(opts.maxStates)};
const settleMs = ${JSON.stringify(opts.settleMs)};

async function sleep(ms) {
  return new Promise(r => setTimeout(r, ms));
}

const triggers = await tab.evaluate((limit) => {
  const candidates = Array.from(document.querySelectorAll(
    '[aria-expanded], [aria-haspopup], [role="tab"][aria-selected="false"], details > summary'
  ));
  const out = [];
  let idx = 0;
  for (const el of candidates) {
    if (out.length >= limit) break;
    const tag = el.tagName.toLowerCase();
    if (['input', 'textarea', 'select'].includes(tag)) continue;
    if (tag === 'button' && (el.getAttribute('type') || '').toLowerCase() === 'submit') continue;
    const rect = el.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) continue;
    const cs = getComputedStyle(el);
    if (cs.visibility === 'hidden' || cs.display === 'none') continue;
    const marker = 'rev-state-trigger-' + (idx++);
    el.setAttribute('data-rev-state-trigger', marker);
    out.push({
      marker,
      selector: '[data-rev-state-trigger="' + marker + '"]',
      label: (el.getAttribute('aria-label') || el.textContent || tag).trim().replace(/\\s+/g, ' ').slice(0, 80),
      tag,
      ariaExpanded: el.getAttribute('aria-expanded'),
      ariaHaspopup: el.getAttribute('aria-haspopup'),
      role: el.getAttribute('role'),
    });
  }
  return out;
}, maxStates);

const baseUrl = await tab.url();
const states = [];

for (let i = 0; i < triggers.length; i++) {
  const t = triggers[i];
  const before = await tab.evaluate((sel) => {
    const el = document.querySelector(sel);
    return {
      expanded: el ? el.getAttribute('aria-expanded') : null,
      dialogCount: document.querySelectorAll('dialog[open], [role="dialog"], [role="menu"], [role="listbox"]').length,
      url: location.href,
    };
  }, t.selector);

  try {
    await tab.click(t.selector);
    if (settleMs > 0) await sleep(settleMs);
    const after = await tab.evaluate((sel) => {
      const el = document.querySelector(sel);
      const openDialogs = Array.from(document.querySelectorAll('dialog[open], [role="dialog"], [role="menu"], [role="listbox"]'))
        .slice(0, 5)
        .map(d => ({
          role: d.getAttribute('role') || d.tagName.toLowerCase(),
          text: (d.textContent || '').trim().replace(/\\s+/g, ' ').slice(0, 200),
        }));
      return {
        expanded: el ? el.getAttribute('aria-expanded') : null,
        dialogCount: openDialogs.length,
        openDialogs,
        url: location.href,
      };
    }, t.selector);
    const shot = await tab.screenshot({ fullPage: false });
    states.push({
      index: i + 1,
      trigger_label: t.label,
      trigger_selector: t.selector,
      screenshotPath: shot && typeof shot === 'object' ? (shot.path || shot.filePath || null) : null,
      changes: {
        expanded_changed: before.expanded !== after.expanded,
        before_expanded: before.expanded,
        after_expanded: after.expanded,
        dialog_delta: after.dialogCount - before.dialogCount,
        open_dialogs: after.openDialogs,
        url_changed: before.url !== after.url,
        after_url: after.url,
      },
    });
  } catch (err) {
    states.push({
      index: i + 1,
      trigger_label: t.label,
      trigger_selector: t.selector,
      screenshotPath: null,
      changes: { error: String(err && err.message ? err.message : err) },
    });
  }

  // Restore page state gently
  try {
    await tab.press('Escape');
    const nowUrl = await tab.url();
    if (nowUrl !== baseUrl) {
      await tab.goto(baseUrl);
    }
    if (settleMs > 0) await sleep(Math.min(settleMs, 200));
  } catch {
    // Best-effort reset
  }
}

return { url: baseUrl, triggerCount: triggers.length, states };
`;
}

function createDefaultDesktopRunner(session: ToolSession): DesktopSurfaceRunner {
	return {
		async captureWindow(params): Promise<DesktopCaptureResult> {
			const { createComputerPrelude } = require("./computer");
			const prelude =
				session.getEvalPreludes?.()?.find((p: { name: string }) => p.name === "computer") ??
				createComputerPrelude(session);
			const filter: Record<string, unknown> = {};
			if (params.app) filter.app = params.app;
			if (params.title) filter.title = params.title;
			const lookupExpr = params.windowId
				? `await desktop.window(${JSON.stringify(params.windowId)})`
				: Object.keys(filter).length > 0
					? `await desktop.window(${JSON.stringify(filter)})`
					: `await desktop.focusedWindow()`;
			const code = `
const win = ${lookupExpr};
if (!win) throw new Error("No matching desktop window found.");
const shot = await win.screenshot({ silent: true });
let axTree = "";
try {
  axTree = await win.ax({ maxDepth: ${JSON.stringify(params.maxDepth)} });
} catch (err) {
  axTree = "# AX unavailable: " + String(err && err.message ? err.message : err);
}
return {
  window: { id: win.id, app: win.app, title: win.title, pid: win.pid, bounds: win.bounds },
  screenshotPath: shot && typeof shot === "object" ? (shot.path || null) : null,
  axTree: typeof axTree === "string" ? axTree : String(axTree ?? ""),
};
`;
			const result = await prelude.invoke(
				{ action: "run", code, read_only: true, timeout: Math.ceil(params.timeoutMs / 1000) },
				{ signal: params.signal ?? new AbortController().signal },
			);
			const details = (result && typeof result === "object" && "details" in result ? result.details : undefined) as
				| Record<string, unknown>
				| undefined;
			const value = (details?.value ?? details?.returnValue ?? details) as DesktopCaptureResult | undefined;
			if (!value || !value.window) {
				throw new ToolError("Desktop capture did not return window metadata or screenshot.");
			}
			return value;
		},
	};
}

export function parseAxTreeLines(axTree: string): Array<{
	depth: number;
	role: string;
	label?: string;
	ref?: string;
	value?: string;
}> {
	const nodes: Array<{ depth: number; role: string; label?: string; ref?: string; value?: string }> = [];
	for (const line of axTree.split("\n")) {
		const m = line.match(/^(\s*)-\s+([a-zA-Z0-9_.-]+)(?:\s+"([^"]*)")?(?:\s+\[ref=([^\]]+)\])?(?::\s*"([^"]*)")?/);
		if (!m) continue;
		nodes.push({
			depth: Math.floor((m[1]?.length ?? 0) / 2),
			role: m[2]!,
			...(m[3] ? { label: m[3] } : {}),
			...(m[4] ? { ref: m[4] } : {}),
			...(m[5] ? { value: redactSecrets(m[5]) } : {}),
		});
	}
	return nodes;
}

export function parseAndroidUiHierarchyXml(xml: string): Array<{
	class_name: string;
	resource_id?: string;
	text?: string;
	content_desc?: string;
	bounds?: string;
	clickable: boolean;
	enabled: boolean;
}> {
	const nodes: Array<{
		class_name: string;
		resource_id?: string;
		text?: string;
		content_desc?: string;
		bounds?: string;
		clickable: boolean;
		enabled: boolean;
	}> = [];
	const nodeRegex = /<node\b([^>]+?)\/?>/g;
	for (const match of xml.matchAll(nodeRegex)) {
		if (nodes.length >= 1000) break;
		const attrs = match[1] ?? "";
		const getAttr = (name: string): string | undefined => {
			const attrMatch = attrs.match(new RegExp(`\\b${name}="([^"]*)"`));
			return attrMatch?.[1] || undefined;
		};
		const className = getAttr("class") ?? "unknown";
		const resourceId = getAttr("resource-id");
		const text = getAttr("text");
		const contentDesc = getAttr("content-desc");
		const bounds = getAttr("bounds");
		nodes.push({
			class_name: className,
			...(resourceId ? { resource_id: resourceId } : {}),
			...(text ? { text: redactSecrets(text) } : {}),
			...(contentDesc ? { content_desc: redactSecrets(contentDesc) } : {}),
			...(bounds ? { bounds } : {}),
			clickable: getAttr("clickable") === "true",
			enabled: getAttr("enabled") !== "false",
		});
	}
	return nodes;
}

function parseAdbDevices(raw: string): Array<{ serial: string; state: string }> {
	const out: Array<{ serial: string; state: string }> = [];
	for (const line of raw.split(/\r?\n/)) {
		const trimmed = line.trim();
		if (!trimmed || trimmed.startsWith("List of devices") || trimmed.startsWith("*")) continue;
		const parts = trimmed.split(/\s+/);
		if (parts.length >= 2) {
			out.push({ serial: parts[0]!, state: parts[1]! });
		}
	}
	return out;
}

export class UiSurfaceCaptureTool implements AgentTool<typeof uiSurfaceCaptureSchema, UiSurfaceCaptureDetails> {
	readonly name = "ui_surface_capture";
	readonly label = "UI Surface & State Capture";
	readonly summary =
		"Capture structured visual and control-tree evidence (screenshots, design tokens, layout outline, interactive menu/dialog/tab states, desktop AX trees, or Android uiautomator trees) into .reverse/blueprint/ui/ with optional EvidenceStore and replication_ledger binding.";
	readonly description: string;
	readonly parameters = uiSurfaceCaptureSchema;
	readonly strict = true;
	readonly loadMode = "discoverable";
	readonly approval = (args: unknown): ToolApprovalDecision => {
		if (args && typeof args === "object" && "action" in args && String(args.action) === "capture_web_states") {
			return "exec";
		}
		return "write";
	};

	private readonly browserRunner: BrowserReverseRunner;
	private readonly desktopRunner: DesktopSurfaceRunner;
	private readonly adbRunner: AdbRunner;
	private readonly which?: SkillRequirementWhich;

	constructor(
		private readonly session: ToolSession,
		options: UiSurfaceCaptureToolOptions = {},
	) {
		this.description = prompt.render(uiSurfaceCaptureDescription);
		this.browserRunner = options.browserRunner ?? createDefaultBrowserReverseRunner(session);
		this.desktopRunner = options.desktopRunner ?? createDefaultDesktopRunner(session);
		this.adbRunner = options.adbRunner ?? defaultAdbRunner;
		this.which = options.which;
	}

	async execute(
		_toolCallId: string,
		params: UiSurfaceCaptureParams,
		signal?: AbortSignal,
		_onUpdate?: (result: AgentToolResult<UiSurfaceCaptureDetails>) => void,
		_context?: AgentToolContext,
	): Promise<AgentToolResult<UiSurfaceCaptureDetails> & { details: UiSurfaceCaptureDetails }> {
		throwIfAborted(signal);

		const projectDir = this.session.cwd ?? getProjectDir();
		const workspacePath = params.workspace_path || DEFAULT_WORKSPACE_DIR;
		const surfaceId = sanitizeSurfaceId(params.surface_id);
		const outputDir = params.output_dir
			? assertWithinPath(projectDir, params.output_dir)
			: path.join(assertWithinPath(projectDir, workspacePath), "blueprint", "ui", surfaceId);
		const relativeOutputDir = path.relative(projectDir, outputDir) || ".";
		await fs.mkdir(outputDir, { recursive: true });

		const timeoutMs = Math.max(5_000, Math.min(params.timeout_ms ?? DEFAULT_TIMEOUT_MS, 180_000));
		const createdFiles: string[] = [];
		const artifacts: ReplicationArtifactAttachment[] = [];

		const writeJson = async (
			relName: string,
			data: unknown,
			kind?: ReplicationArtifactAttachment["kind"],
			note?: string,
		) => {
			const dest = assertWithinPath(outputDir, relName);
			await atomicWriteFile(dest, deterministicJsonStringify(data));
			const projRel = path.relative(projectDir, dest);
			createdFiles.push(projRel);
			if (kind) {
				artifacts.push({ path: projRel, kind, ...(note ? { note } : {}) });
			}
			return projRel;
		};

		const copyScreenshotIfPresent = async (
			sourcePath: string | null | undefined,
			destRelName: string,
			note?: string,
		): Promise<string | undefined> => {
			if (!sourcePath) return undefined;
			try {
				const raw = await fs.readFile(sourcePath);
				const dest = assertWithinPath(outputDir, destRelName);
				await atomicWriteFile(dest, raw);
				const projRel = path.relative(projectDir, dest);
				createdFiles.push(projRel);
				artifacts.push({ path: projRel, kind: "screenshot", ...(note ? { note } : {}) });
				return projRel;
			} catch {
				return undefined;
			}
		};

		const recordAndBind = async (
			locator: string,
			title: string,
			content: string,
		): Promise<{ evidenceId?: string; boundItemId?: string }> => {
			if (params.record_evidence === false) {
				return {};
			}
			const evidenceStore = new EvidenceStore({ repositoryRoot: projectDir });
			const fact = await evidenceStore.addFact({
				kind: "fact",
				title,
				target: params.url || params.app || params.serial || surfaceId,
				sourceTool: "ui_surface_capture",
				locator,
				subject: params.feature || surfaceId,
				assurance: "dynamic_call_observation",
				content: redactSecrets(content),
				tags: ["ui", "surface", surfaceId, ...(params.feature ? [params.feature] : [])],
			});

			let boundItemId: string | undefined;
			if (params.bind_item_id) {
				await bindReplicationEvidence(
					projectDir,
					evidenceStore,
					{
						item_id: params.bind_item_id,
						case_kind: (params.case_kind ?? "happy_path") as EvidenceCaseKind,
						evidence_ids: [fact.id],
						artifacts,
						notes: title,
					},
					workspacePath,
				);
				boundItemId = params.bind_item_id;
			}
			return { evidenceId: fact.id, boundItemId };
		};

		try {
			switch (params.action) {
				case "capture_web": {
					const tabName = params.tab_name?.trim() || "ui-capture";
					if (params.url) {
						await this.browserRunner.openTab(tabName, params.url, signal);
					} else if (!this.browserRunner.getTab(tabName)) {
						throw new ToolError(`Browser tab '${tabName}' is not open; supply 'url' or open a tab first.`);
					}

					const widths = (params.widths && params.widths.length > 0 ? params.widths : DEFAULT_WEB_WIDTHS)
						.map(w => Math.max(320, Math.min(3840, Math.round(w))))
						.slice(0, 6);
					const height = Math.max(320, Math.min(4000, Math.round(params.height ?? DEFAULT_WEB_HEIGHT)));
					const settleMs = Math.max(0, Math.min(5000, Math.round(params.settle_ms ?? DEFAULT_SETTLE_MS)));

					const runRes = await this.browserRunner.runInTab(tabName, {
						code: buildWebCaptureCode({ widths, height, settleMs }),
						timeoutMs,
						signal,
					});
					const payload = runRes.returnValue as
						| {
								url?: string;
								title?: string;
								captures?: Array<{
									width: number;
									height: number;
									screenshotPath?: string | null;
									dom?: {
										tokens?: Record<string, unknown>;
										layout?: Record<string, unknown>;
										assets?: Record<string, unknown>;
										viewport?: Record<string, unknown>;
									};
								}>;
						  }
						| undefined;

					const captures = payload?.captures ?? [];
					const viewports: WebViewportArtifact[] = [];
					let primaryTokens: Record<string, unknown> = {};
					const layoutsByWidth: Record<string, unknown> = {};
					let primaryAssets: Record<string, unknown> = {};

					for (const cap of captures) {
						const shotRel = await copyScreenshotIfPresent(
							cap.screenshotPath,
							`viewport-${cap.width}.png`,
							`Web viewport ${cap.width}x${cap.height}`,
						);
						if (Object.keys(primaryTokens).length === 0 && cap.dom?.tokens) {
							primaryTokens = cap.dom.tokens;
						}
						if (Object.keys(primaryAssets).length === 0 && cap.dom?.assets) {
							primaryAssets = cap.dom.assets;
						}
						layoutsByWidth[String(cap.width)] = {
							viewport: cap.dom?.viewport ?? { width: cap.width, height: cap.height },
							layout: cap.dom?.layout ?? {},
						};
						const controls = Array.isArray(cap.dom?.layout?.controls) ? cap.dom.layout.controls.length : 0;
						const landmarks = Array.isArray(cap.dom?.layout?.landmarks) ? cap.dom.layout.landmarks.length : 0;
						viewports.push({
							width: cap.width,
							height: cap.height,
							...(shotRel ? { screenshot_path: shotRel } : {}),
							layout_summary: { landmarks, controls },
						});
					}

					await writeJson("tokens.json", primaryTokens, "schema", "Extracted CSS design tokens");
					await writeJson(
						"layout.json",
						{
							url: payload?.url ?? params.url,
							title: payload?.title,
							layouts: layoutsByWidth,
							assets: primaryAssets,
						},
						"ui_tree",
						"DOM landmarks, controls, forms, links, and assets",
					);
					await writeJson("capture.json", {
						surface_id: surfaceId,
						mode: "web",
						url: payload?.url ?? params.url,
						title: payload?.title,
						captured_at: new Date().toISOString(),
						viewports,
					});

					const finalUrl = payload?.url ?? params.url ?? tabName;
					const { evidenceId, boundItemId } = await recordAndBind(
						`web:${finalUrl}#${widths.join(",")}`,
						`Captured web UI surface '${surfaceId}' (${widths.join(", ")}px)`,
						`Captured ${viewports.length} viewport(s) for ${finalUrl} (title: ${payload?.title ?? "unknown"}). Saved layout outline, design tokens, and screenshots to ${relativeOutputDir}.`,
					);

					return {
						content: [
							{
								type: "text",
								text: [
									`# Captured Web UI Surface: \`${surfaceId}\``,
									"",
									`- **URL**: \`${finalUrl}\``,
									`- **Viewports**: ${widths.map(w => `${w}x${height}`).join(", ")}`,
									`- **Output Directory**: \`${relativeOutputDir}\``,
									`- **Files**: ${createdFiles.map(f => `\`${f}\``).join(", ")}`,
									...(evidenceId ? [`- **Evidence ID**: \`${evidenceId}\``] : []),
									...(boundItemId ? [`- **Bound Ledger Item**: \`${boundItemId}\``] : []),
								].join("\n"),
							},
						],
						details: {
							action: "capture_web",
							surface_id: surfaceId,
							output_dir: outputDir,
							relative_output_dir: relativeOutputDir,
							created_files: createdFiles,
							artifacts,
							evidence_id: evidenceId,
							bound_item_id: boundItemId,
							url: finalUrl,
							viewports,
						},
					};
				}

				case "capture_web_states": {
					const tabName = params.tab_name?.trim() || "ui-capture";
					if (params.url) {
						await this.browserRunner.openTab(tabName, params.url, signal);
					} else if (!this.browserRunner.getTab(tabName)) {
						throw new ToolError(`Browser tab '${tabName}' is not open; supply 'url' or open a tab first.`);
					}
					const maxStates = Math.max(
						1,
						Math.min(MAX_WEB_STATES, Math.round(params.max_states ?? DEFAULT_MAX_STATES)),
					);
					const settleMs = Math.max(0, Math.min(5000, Math.round(params.settle_ms ?? DEFAULT_SETTLE_MS)));

					const runRes = await this.browserRunner.runInTab(tabName, {
						code: buildWebStatesCode({ maxStates, settleMs }),
						timeoutMs,
						signal,
					});
					const payload = runRes.returnValue as
						| {
								url?: string;
								triggerCount?: number;
								states?: Array<{
									index: number;
									trigger_label: string;
									trigger_selector: string;
									screenshotPath?: string | null;
									changes: Record<string, unknown>;
								}>;
						  }
						| undefined;

					await fs.mkdir(path.join(outputDir, "states"), { recursive: true });
					const states: WebStateCaptureEntry[] = [];
					for (const st of payload?.states ?? []) {
						const shotRel = await copyScreenshotIfPresent(
							st.screenshotPath,
							`states/state-${st.index}.png`,
							`Interactive state #${st.index}: ${st.trigger_label}`,
						);
						states.push({
							index: st.index,
							trigger_label: st.trigger_label,
							trigger_selector: st.trigger_selector,
							...(shotRel ? { screenshot_path: shotRel } : {}),
							changes: st.changes,
						});
					}

					const finalUrl = payload?.url ?? params.url ?? tabName;
					await writeJson(
						"states/states.json",
						{
							surface_id: surfaceId,
							url: finalUrl,
							captured_at: new Date().toISOString(),
							trigger_count: payload?.triggerCount ?? states.length,
							states,
						},
						"ui_tree",
						"Interactive menu/dialog/tab state deltas",
					);

					const { evidenceId, boundItemId } = await recordAndBind(
						`web-states:${finalUrl}#${states.length}`,
						`Captured ${states.length} interactive web state(s) for '${surfaceId}'`,
						`Enumerated ${states.length} interactive UI trigger(s) on ${finalUrl} (menus/dialogs/tabs/details) and recorded before/after deltas in ${relativeOutputDir}/states/states.json.`,
					);

					return {
						content: [
							{
								type: "text",
								text: [
									`# Captured Interactive Web States: \`${surfaceId}\``,
									"",
									`- **URL**: \`${finalUrl}\``,
									`- **States Captured**: ${states.length}`,
									`- **Output Directory**: \`${relativeOutputDir}/states\``,
									...(evidenceId ? [`- **Evidence ID**: \`${evidenceId}\``] : []),
									...(boundItemId ? [`- **Bound Ledger Item**: \`${boundItemId}\``] : []),
								].join("\n"),
							},
						],
						details: {
							action: "capture_web_states",
							surface_id: surfaceId,
							output_dir: outputDir,
							relative_output_dir: relativeOutputDir,
							created_files: createdFiles,
							artifacts,
							evidence_id: evidenceId,
							bound_item_id: boundItemId,
							url: finalUrl,
							states,
						},
					};
				}

				case "capture_desktop": {
					const maxDepth = Math.max(1, Math.min(20, Math.round(params.max_depth ?? 8)));
					const desktopRes = await this.desktopRunner.captureWindow({
						app: params.app,
						title: params.title,
						windowId: params.window_id,
						maxDepth,
						timeoutMs,
						signal,
					});

					let shotRel: string | undefined;
					if (desktopRes.screenshotBytes && desktopRes.screenshotBytes.byteLength > 0) {
						const dest = assertWithinPath(outputDir, "window.png");
						await atomicWriteFile(dest, Buffer.from(desktopRes.screenshotBytes));
						shotRel = path.relative(projectDir, dest);
						createdFiles.push(shotRel);
						artifacts.push({ path: shotRel, kind: "screenshot", note: "Desktop window screenshot" });
					} else {
						shotRel = await copyScreenshotIfPresent(
							desktopRes.screenshotPath,
							"window.png",
							"Desktop window screenshot",
						);
					}

					const rawAx = desktopRes.axTree ?? "";
					const parsedNodes = parseAxTreeLines(rawAx);
					await writeJson(
						"ui-tree.json",
						{
							surface_id: surfaceId,
							window: desktopRes.window,
							node_count: parsedNodes.length,
							nodes: parsedNodes,
							raw_ax: redactSecrets(rawAx),
						},
						"ui_tree",
						"Desktop Accessibility control tree",
					);
					await writeJson("capture.json", {
						surface_id: surfaceId,
						mode: "desktop",
						captured_at: new Date().toISOString(),
						window: desktopRes.window,
						screenshot_path: shotRel,
						control_count: parsedNodes.length,
					});

					const winLabel = `${desktopRes.window.app ?? "desktop"}${desktopRes.window.title ? `:${desktopRes.window.title}` : ""}`;
					const { evidenceId, boundItemId } = await recordAndBind(
						`desktop:${winLabel}`,
						`Captured desktop window '${surfaceId}' (${winLabel})`,
						`Captured desktop window screenshot and ${parsedNodes.length} Accessibility tree control(s) for ${winLabel} into ${relativeOutputDir}.`,
					);

					return {
						content: [
							{
								type: "text",
								text: [
									`# Captured Desktop UI Surface: \`${surfaceId}\``,
									"",
									`- **Window**: ${winLabel}`,
									`- **Controls Parsed**: ${parsedNodes.length}`,
									`- **Output Directory**: \`${relativeOutputDir}\``,
									`- **Files**: ${createdFiles.map(f => `\`${f}\``).join(", ")}`,
									...(evidenceId ? [`- **Evidence ID**: \`${evidenceId}\``] : []),
									...(boundItemId ? [`- **Bound Ledger Item**: \`${boundItemId}\``] : []),
								].join("\n"),
							},
						],
						details: {
							action: "capture_desktop",
							surface_id: surfaceId,
							output_dir: outputDir,
							relative_output_dir: relativeOutputDir,
							created_files: createdFiles,
							artifacts,
							evidence_id: evidenceId,
							bound_item_id: boundItemId,
							window: desktopRes.window,
							control_count: parsedNodes.length,
						},
					};
				}

				case "capture_android": {
					const adbCheck = checkToolRequirements([{ id: "adb", optional: false }], { which: this.which })[0];
					if (!adbCheck || !adbCheck.foundPath) {
						throw new ToolError(
							"Missing required 'adb' binary for capture_android. Install Android platform-tools via 'reverse setup reverse adb'.",
						);
					}
					const adbBin = adbCheck.foundPath;
					let serial = params.serial?.trim();
					if (serial && !SERIAL_PATTERN.test(serial)) {
						throw new ToolError(`Invalid Android device serial '${serial}'.`);
					}
					if (!serial) {
						const devRes = await this.adbRunner(adbBin, ["devices"], {
							cwd: projectDir,
							timeoutMs: 15_000,
							maxBytes: 64 * 1024,
							signal,
						});
						const online = parseAdbDevices(Buffer.from(devRes.stdout).toString("utf8")).filter(
							d => d.state === "device",
						);
						if (online.length === 0) {
							throw new ToolError("No online Android device attached. Connect a device or specify 'serial'.");
						}
						if (online.length > 1) {
							throw new ToolError(
								`Multiple Android devices attached (${online.map(d => d.serial).join(", ")}); specify 'serial' explicitly.`,
							);
						}
						serial = online[0]!.serial;
					}

					const adbArgs = (rest: string[]) => ["-s", serial!, ...rest];

					// 1. Screencap PNG
					const capRes = await this.adbRunner(adbBin, adbArgs(["exec-out", "screencap", "-p"]), {
						cwd: projectDir,
						timeoutMs,
						maxBytes: MAX_SCREENSHOT_BYTES,
						signal,
					});
					let shotRel: string | undefined;
					if (capRes.exitCode === 0 && capRes.stdout.byteLength > 8) {
						const dest = assertWithinPath(outputDir, "screen.png");
						await atomicWriteFile(dest, Buffer.from(capRes.stdout));
						shotRel = path.relative(projectDir, dest);
						createdFiles.push(shotRel);
						artifacts.push({ path: shotRel, kind: "screenshot", note: `Android screenshot (${serial})` });
					}

					// 2. UIAutomator hierarchy XML
					const dumpRes = await this.adbRunner(adbBin, adbArgs(["exec-out", "uiautomator", "dump", "/dev/tty"]), {
						cwd: projectDir,
						timeoutMs,
						maxBytes: MAX_UI_TREE_BYTES,
						signal,
					});
					const dumpText = Buffer.from(dumpRes.stdout).toString("utf8");
					const xmlStart = dumpText.indexOf("<?xml");
					const hierarchyStart = xmlStart >= 0 ? xmlStart : dumpText.indexOf("<hierarchy");
					const xmlBody = hierarchyStart >= 0 ? dumpText.slice(hierarchyStart) : "";
					const parsedNodes = xmlBody ? parseAndroidUiHierarchyXml(xmlBody) : [];
					if (xmlBody) {
						const xmlDest = assertWithinPath(outputDir, "ui-tree.xml");
						await atomicWriteFile(xmlDest, redactSecrets(xmlBody));
						const xmlRel = path.relative(projectDir, xmlDest);
						createdFiles.push(xmlRel);
					}

					// 3. Current top activity (best-effort)
					let activity: string | undefined;
					const actRes = await this.adbRunner(adbBin, adbArgs(["shell", "dumpsys", "window", "windows"]), {
						cwd: projectDir,
						timeoutMs: 15_000,
						maxBytes: 256 * 1024,
						signal,
					});
					if (actRes.exitCode === 0) {
						const actText = Buffer.from(actRes.stdout).toString("utf8");
						const m = actText.match(/mCurrentFocus=Window\{[^}]*\s+([^\s}]+)\}/);
						if (m?.[1]) activity = m[1];
					}

					await writeJson(
						"ui-tree.json",
						{
							surface_id: surfaceId,
							serial,
							activity,
							node_count: parsedNodes.length,
							nodes: parsedNodes,
						},
						"ui_tree",
						`Android UIAutomator tree (${serial})`,
					);
					await writeJson("capture.json", {
						surface_id: surfaceId,
						mode: "android",
						serial,
						activity,
						captured_at: new Date().toISOString(),
						screenshot_path: shotRel,
						control_count: parsedNodes.length,
					});

					const { evidenceId, boundItemId } = await recordAndBind(
						`android:${serial}:${activity ?? surfaceId}`,
						`Captured Android UI surface '${surfaceId}' (${activity ?? serial})`,
						`Captured Android screenshot and ${parsedNodes.length} UIAutomator node(s) on device ${serial}${activity ? ` (activity ${activity})` : ""} into ${relativeOutputDir}.`,
					);

					return {
						content: [
							{
								type: "text",
								text: [
									`# Captured Android UI Surface: \`${surfaceId}\``,
									"",
									`- **Device Serial**: \`${serial}\``,
									...(activity ? [`- **Activity**: \`${activity}\``] : []),
									`- **Controls Parsed**: ${parsedNodes.length}`,
									`- **Output Directory**: \`${relativeOutputDir}\``,
									`- **Files**: ${createdFiles.map(f => `\`${f}\``).join(", ")}`,
									...(evidenceId ? [`- **Evidence ID**: \`${evidenceId}\``] : []),
									...(boundItemId ? [`- **Bound Ledger Item**: \`${boundItemId}\``] : []),
								].join("\n"),
							},
						],
						details: {
							action: "capture_android",
							surface_id: surfaceId,
							output_dir: outputDir,
							relative_output_dir: relativeOutputDir,
							created_files: createdFiles,
							artifacts,
							evidence_id: evidenceId,
							bound_item_id: boundItemId,
							serial,
							activity,
							control_count: parsedNodes.length,
						},
					};
				}
			}
		} catch (error) {
			if (error instanceof ToolError) throw error;
			throw new ToolError(error instanceof Error ? error.message : String(error));
		}
	}
}
