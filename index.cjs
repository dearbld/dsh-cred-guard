"use strict";
// dsh-cred-guard — credential truth-value comparison gate for DSH agents.
//
// Complements pattern-based credential scanners: detects prefix-less random strings
// by comparing resolved credential values against file content (literal includes match).
//
// Values obtained via ctx.credentials.resolve(REF); never reads credential store files
// directly; output reports only location + REF name, never echoes values.
// Implementation: resolve per-operation (.value required); values in local vars only;
// literal includes match (no RegExp from values); reports REF name + tier only.
//
// On-demand tool (not scheduled): A-tier hits and unresolved are advisory only.
// Serial readFile per item (peak = largest single file, not full concurrent load).

const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");

const NAME = "cred-guard";

// ── Path resolution (single point; config can redirect) ──
function resolvePaths(config) {
	const home = os.homedir();
	return {
		workspace: config.workspace || path.join(home, "workspace"),
		dbPath:
			config.dbPath ||
			path.join(home, ".dsh", "memory.sqlite3"),
		dshHome: config.dshHome || path.join(home, ".dsh"),
	};
}

// ── conf：包内 refs.json（A 档比对，C 档排除）；读失败不抛，调用时报错。──
// 冷启动防线（#5001 假绿族）：conf 读取失败不抛——工具照常注册，调用时报可诊断错误
// （dsh-memory 冷启动案教训的反面：绝不静默不注册＝装了等于没装）。
function loadConf() {
	try {
		const raw = fs.readFileSync(path.join(__dirname, "refs.json"), "utf8");
		const conf = JSON.parse(raw);
		const tiers = conf && conf.tiers;
		if (
			!tiers ||
			!Array.isArray(tiers.A) ||
			!Array.isArray(tiers.B) ||
			!Array.isArray(tiers.C)
		)
			return { ok: false, reason: "refs.json tiers 结构缺失（A/B/C 数组）" };
		return { ok: true, tiers, notes: conf.notes || {} };
	} catch (e) {
		return { ok: false, reason: "refs.json 不可读：" + (e && e.code ? e.code : "parse/IO") };
	}
}

// ── F1 白名单（设计 §五·V1 十扩展 + .ts/.mjs/.html + 备份族 + 无扩展名）──
const TEXT_EXT = new Set([
	".md", ".json", ".log", ".yml", ".yaml", ".sh", ".cjs", ".js", ".py", ".txt",
	".ts", ".mjs", ".html",
]);
const BACKUP_PREFIXES = [".bak", ".before", ".改前", ".sample", ".err"]; // 族：含 .bak-2026xxxx 变体（段前缀匹配）
const SKIP_DIRS = new Set(["node_modules", ".git", "__pycache__", ".DS_Store"]);
const BINARY_EXT = new Set([
	".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".tar",
	".gz", ".sqlite3", ".db", ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4",
	".mov", ".icloud", ".pyc",
]);

function isScanTarget(basename) {
	if (BINARY_EXT.has(path.extname(basename).toLowerCase())) return false;
	if (TEXT_EXT.has(path.extname(basename).toLowerCase())) return true;
	for (const p of BACKUP_PREFIXES)
		if (basename.includes(p)) return true; // settings.yaml.bak / x.bak-20260101 / .改前 族
	return !basename.includes("."); // 无扩展名文件（settings.yaml.imported 型·1828 件——V1 缺口④补面）
}

// ── F3：~/.dsh 根 maxdepth1——必排凭证库本体与全部 .bak 快照（红线自撞防）──
function f3Skip(basename) {
	return basename.startsWith(".credentials.yaml"); // 本体 + .bak* 变体全族
}

// ── 凭证取值（🔴 resolve 返回 ResolvedCredential {value,source}·必取 .value——#16522）──
async function resolveKey(ctx, ref) {
	try {
		const c = await ctx.credentials.resolve(ref);
		if (!c) return "";
		if (typeof c === "object" && "value" in c) return String(c.value || "");
		return String(c || "");
	} catch {
		return ""; // catch 空吞系正解（零明文四禁之三：禁入 catch 错误串）
	}
}

// ── 比对核心（纯函数·selftest 与扫描共用同一核心——防「验的不是跑的」）──
// needles: [{ref, tier, value}]·已滤空值与异常短值（MIN_LEN 防误报雪崩——值 <4 不比对）
const MIN_VALUE_LEN = 4;
function scanLine(where, lineNo, text, needles, hits) {
	for (const n of needles) {
		if (text.includes(n.value)) hits.push({ file: where, line: lineNo, ref: n.ref, tier: n.tier });
	}
	return hits;
}

// ── F1 工作区树遍历（维6·逐件串行 readFile·同步遍历避免句柄堆积）──
function* walk(dir) {
	let entries;
	try {
		entries = fs.readdirSync(dir, { withFileTypes: true });
	} catch {
		return;
	}
	for (const ent of entries) {
		if (ent.name.startsWith(".DS_Store")) continue;
		const full = path.join(dir, ent.name);
		if (ent.isDirectory()) {
			if (SKIP_DIRS.has(ent.name)) continue;
			yield* walk(full);
		} else if (ent.isFile()) {
			yield full;
		}
	}
}

// ── 主扫描 ──
async function sweep(ctx, conf, paths, mode, cfg) {
	const P = resolvePaths(cfg || {});
	const t0 = Date.now();

	// 值面：A+B 档现解析（C 档排除不比对）；失败计数进 unresolved（维4·不静默）
	const unresolved = [];
	const needles = [];
	for (const tier of ["A", "B"]) {
		for (const ref of conf.tiers[tier]) {
			const v = await resolveKey(ctx, ref);
			if (!v) {
				unresolved.push(ref + "(" + tier + "档)");
				continue;
			}
			if (v.length < MIN_VALUE_LEN) {
				unresolved.push(ref + "(值异常短·防御跳过)");
				continue;
			}
			needles.push({ ref, tier, value: v }); // 值只存局部变量·随函数出栈即不可达
		}
	}

	const hits = [];
	let scannedFiles = 0,
		scannedNoExt = 0,
		scannedBackups = 0,
		skippedBinary = 0,
		skippedOversize = 0;
	// Per-file size cap (prevents memory pressure from very large files;
	// oversize items counted as skippedOversize, not silently skipped)
	const MAX_FILE_BYTES = 50 * 1024 * 1024;

	const scanText = (where, text) => {
		const lines = text.split("\n");
		for (let i = 0; i < lines.length; i++) {
			scanLine(where, i + 1, lines[i], needles, hits);
		}
	};

	if (mode === "file") {
		// 指定路径模式（人工单发/复核用）
		for (const f of paths || []) {
			try {
				if (fs.statSync(f).size > MAX_FILE_BYTES) {
					skippedOversize++;
					unresolved.push("FILE_OVERSIZE:" + f);
					continue;
				}
				scanText(f, fs.readFileSync(f, "utf8"));
				scannedFiles++;
			} catch {
				unresolved.push("FILE_UNREADABLE:" + f);
			}
		}
	} else {
		// F1 工作区全量
		for (const full of walk(P.workspace)) {
			const base = path.basename(full);
			if (BINARY_EXT.has(path.extname(base).toLowerCase())) {
				skippedBinary++;
				continue;
			}
			try {
				if (fs.statSync(full).size > MAX_FILE_BYTES) {
					skippedOversize++; // 帽上件显性计数（八维实勘 10-01）
					continue;
				}
				scanText(full, fs.readFileSync(full, "utf8")); // 维6：串行·峰值=最大单件
				scannedFiles++;
				if (!base.includes(".")) scannedNoExt++;
				else if (BACKUP_PREFIXES.some((p) => base.includes(p))) scannedBackups++;
			} catch {
				skippedBinary++; // 读不动（权限/编码）计跳过——不静默吞计数
			}
		}
		// F3 ~/.dsh 根 maxdepth1（外部明文残留面·V1.1 同法）
		try {
			for (const ent of fs.readdirSync(P.dshHome, { withFileTypes: true })) {
				if (!ent.isFile()) continue;
				if (f3Skip(ent.name)) continue; // 凭证库本体+.bak 全族——红线自撞防
				if (!isScanTarget(ent.name)) continue;
				const full = path.join(P.dshHome, ent.name);
				try {
					if (fs.statSync(full).size > MAX_FILE_BYTES) {
						skippedOversize++;
						continue;
					}
					scanText(full, fs.readFileSync(full, "utf8"));
					scannedFiles++;
				} catch {
					skippedBinary++;
				}
			}
		} catch {
			unresolved.push("F3_UNREADABLE:" + path.basename(P.dshHome)); // 维4 补面：F3 目录不可读不静默（K 路审计 10-01 抓出）
		}
	}

	const scannedMemories = 0; // Memory DB not in scan surface (on-demand tool; file mode only)

	const fail = hits.filter((h) => h.tier === "A").length;
	const warn = hits.filter((h) => h.tier === "B").length;
	const secs = ((Date.now() - t0) / 1000).toFixed(1);

	// 维2 差集 WARN（单向：清单→库；resolve 失败即清单过期嫌疑）
	const stale = unresolved
		.filter((u) => !u.startsWith("FILE_") && !u.startsWith("DB_"))
		.map((u) => "清单过期嫌疑 −" + u);

	const result = {
		mode,
		scanned: { files: scannedFiles, memories: scannedMemories },
		scanface: { noExt: scannedNoExt, backups: scannedBackups, skippedUnreadable: skippedBinary, oversize: skippedOversize },
		fail,
		warn,
		unresolved,
		stale,
		hits: hits.map((h) => ({ file: h.file, line: h.line, ref: h.ref, tier: h.tier })), // 零明文：只 REF 名+档位
		secs: Number(secs),
	};

	// 维5 audit.log（只数字与 REF 名·零明文·追加一行）
	try {
		const line =
			JSON.stringify({
				ts: new Date().toISOString(),
				mode,
				files: scannedFiles,
				memories: scannedMemories,
				fail,
				warn,
				unresolvedRefs: unresolved
					.filter((u) => !u.startsWith("FILE_") && !u.startsWith("DB_"))
					.map((u) => u.replace(/\(.*\)/, "")),
				failRefs: [...new Set(hits.filter((h) => h.tier === "A").map((h) => h.ref))],
			}) + "\n";
		fs.appendFileSync(path.join(P.dshHome, "cred-guard-audit.log"), line);
	} catch {} // 留痕失败不阻断扫描主结果

	return result;
}

// ── selftest（零落盘·真值只经局部变量·与扫描共用同一比对核心——防假绿）──
// 判据：A 档造桩全抓｜C 档零报｜报文零明文自 grep=0（B 档撤出比对后不再要求 B 档检查）
async function selftest(ctx, conf) {
	const checks = [];
	const needles = [];
	const unresolved = [];
	let aTotal = 0;

	for (const tier of ["A", "B"]) {
		for (const ref of conf.tiers[tier]) {
			const v = await resolveKey(ctx, ref);
			if (!v) {
				unresolved.push(ref);
				continue;
			}
			if (v.length >= MIN_VALUE_LEN) needles.push({ ref, tier, value: v });
			aTotal++;
		}
	}

	// ① A/B 档造桩：真值嵌假文本（前后缀噪声——证「嵌中命中」而非「整串等值」）
	let aHit = 0;
	for (const n of needles) {
		const hits = [];
		scanLine("selftest", 1, "noise前缀 " + n.value + " noise后缀", needles, hits);
		if (hits.some((h) => h.ref === n.ref && h.tier === n.tier))
			aHit++;
	}

	// ② C 档零报：C 档 REF 值解析后构造文本比对——C 不在 needles（排除面），预期零命中
	let cFalse = 0;
	for (const ref of conf.tiers.C) {
		const v = await resolveKey(ctx, ref);
		if (!v || v.length < MIN_VALUE_LEN) continue;
		const hits = [];
		scanLine("selftest-c", 1, "x" + v + "x", needles, hits);
		if (hits.length) cFalse++;
	}

	// ③ 假桩不误命中（「真值不可能撞」原则反向证：掩码形态/举义词不命中）
	const decoyHits = [];
	scanLine("decoy", 1, "sk-ant-XXXX…掩码形态 sk-示例 npm_2oMZ…省略", needles, decoyHits);

	// ④ 报文零明文自 grep：对结果序列化全文逐值 includes
	const report = JSON.stringify({ aHit, cFalse, decoy: decoyHits.length });
	let leak = 0;
	for (const n of needles) if (report.includes(n.value)) leak++;

	const pass =
		aHit === aTotal && cFalse === 0 && decoyHits.length === 0 && leak === 0;
	checks.push("A 档造桩全抓 " + aHit + "/" + aTotal);
	checks.push("C 档零报 " + (cFalse === 0 ? "PASS" : "FAIL(" + cFalse + ")"));
	checks.push("假桩零误中 " + (decoyHits.length === 0 ? "PASS" : "FAIL"));
	checks.push("报文零明文自grep " + (leak === 0 ? "PASS" : "FAIL(" + leak + ")"));
	return { pass, checks, unresolved, aTotal };
}

// ── 插件挂载 ──
module.exports = {
	name: NAME,
	inject: ["tools", "credentials"],
	apply(ctx, config) {
		// 🔴 修复（10-01 深夜·R17 后 absent 案）：真 ctx 是受限 Proxy——**禁对 ctx 赋值**
		// （旧码 `ctx.__config = config` 致插件加载失败·loader 状态 absent·工具静默不注册·
		//  假 ctx（普通对象）冷启动预检测不出——#5001 假绿族校训）；cfg 走闭包持有·对齐
		//  loop-breaker/docs-index 共识形态。
		const cfg = config || {};
		const conf = loadConf();
		if (!conf.ok)
			ctx.logger.warn("[" + NAME + "] conf 异常：" + conf.reason + "（工具已注册·调用时报错）");

		ctx.tools.register({
			name: "cred_guard_scan",
			description:
				"凭证真值比对（提示级，外发前自查用）：REF 现取值逐行字面比对。mode=file 查指定 paths / sweep 体检 / selftest。只报位置与 REF 名。",
			// 🔴 修复（10-02 凌晨·真根因二段）：schema 必须嵌在 `parameters:` 键下——
			// 顶层平铺 type/properties/required ⇒ definition.parameters === undefined ⇒
			// 宿主 dsh-tools L3042 `schemaOf` 投影时 snapshotJsonValue(undefined) →
			// 抛 "tool X parameters must be lossless JSON before schema projection"。
			// register 只校验 output 不校验 parameters（错形能注册成功·每会话投影工具表即炸
			// ⇒ 全窗口发消息即崩）。正确形态＝记忆器官 board_read 同款。
			parameters: {
				type: "object",
				properties: {
					mode: { type: "string", enum: ["sweep", "file", "selftest"] },
					paths: { type: "array", items: { type: "string" } },
				},
				required: ["mode"],
			},
			// 🔴 修复（10-02 凌晨·真根因）：宿主 dsh-tools L2881 强校验——register **必带**
			// `output: { schema, render }`（render 必须函数·schema 过 assertSupportedJsonSchema）·
			// 缺即 TypeError → apply 崩 → 条目未激活（err.log 铁证·0.1.3→0.1.6 同错）。
			// 先例形态＝docs-index/code-intel。execute 返回结构化对象·render 渲染 text 字段。
			output: {
				schema: {
					type: "object",
					additionalProperties: true,
					properties: {
						ok: { type: "boolean" },
						mode: { type: "string" },
						fail: { type: "number" },
						warn: { type: "number" },
						unresolved: { type: "number" },
						text: { type: "string" },
					},
					required: ["ok", "text"],
				},
				render: (_a, v) => [
					{
						type: "text",
						text:
							v && typeof v === "object" && typeof v.text === "string"
								? v.text
								: typeof v === "string"
									? v
									: JSON.stringify(v),
					},
				],
			},
			async execute(args) {
				const mode = args && args.mode;
				if (!conf.ok)
					return { ok: false, text: "❌ cred-guard conf 异常：" + conf.reason };
				if (mode === "selftest") {
					const r = await selftest(ctx, conf);
					return {
						ok: r.pass,
						mode: "selftest",
						unresolved: r.unresolved.length,
						text:
							(r.pass ? "✅ selftest 全绿\n" : "❌ selftest 有红\n") +
							r.checks.join("\n") +
							"\nunresolved(" +
							r.unresolved.length +
							")：" +
							(r.unresolved.length ? r.unresolved.join(",") : "无"),
					};
				}
				if (mode !== "sweep" && mode !== "file")
					return { ok: false, text: "❌ mode 须为 sweep|file|selftest" };
				if (mode === "file" && (!Array.isArray(args.paths) || args.paths.length === 0))
					return { ok: false, text: "❌ file 模式须给 paths[]" };
				const r = await sweep(ctx, conf, args.paths, mode, cfg);
				const head =
					"cred-guard " +
					mode +
					" 毕：" +
					r.scanned.files +
					" 件 +" +
					r.scanned.memories +
					" 条·命中 " +
					r.fail +
					"·WARN " +
					r.warn +
					"·unresolved " +
					r.unresolved.length +
					(r.scanface && r.scanface.oversize > 0
						? "·帽跳过 " + r.scanface.oversize + " 件（>50MB）"
						: "") +
					"·" +
					r.secs +
					"s";
				const failLines = r.hits
					.filter((h) => h.tier === "A")
					.map((h) => "命中(凭证) " + h.file + ":" + h.line + " 〈" + h.ref + "·A档〉");
				const warnLines = r.hits
					.filter((h) => h.tier === "B")
					.map((h) => "WARN(提示) " + h.file + ":" + h.line + " 〈" + h.ref + "·B档〉");
				const unresolvedLines =
					r.unresolved.length > 0
						? ["unresolved(" + r.unresolved.length + ")：" + r.unresolved.join(" · ")]
						: []; // 明细显性（DB/FILE 不可读与清单过期嫌疑都在此——零明文：只 REF 名与错误码）
				return {
					ok: true,
					mode,
					fail: r.fail,
					warn: r.warn,
					unresolved: r.unresolved.length,
					text: [head, ...failLines, ...warnLines, ...unresolvedLines].join("\n"),
				};
			},
		});

		ctx.logger.info(
			"[" +
				NAME +
				"] 凭证真值比对已上线（按需工具·conf " +
				(conf.ok
					? "A" + conf.tiers.A.length + "/B" + conf.tiers.B.length + "/C" + conf.tiers.C.length
					: "异常·调用时报错") +
				"·工具 cred_guard_scan）",
		);
	},
};
