//! v2.2 per-market PREFLIGHT (readiness item 8). Read-only, host-side.
//!
//! Decodes a market account's raw bytes with the program's OWN validated readers
//! (`state::read_*`), so no offset is hand-pinned for the market (the hand-pinned-offset
//! failure mode the app has, readiness item 13). The matcher context is a separate
//! program's account. Its two fields are read at the offsets the matcher itself publishes
//! (`release/v22-matcher` 2b08537: `CTX_VAMM_OFFSET` 64 + `V2_BLOCK_CTX_OFFSET` 178 = 242,
//! the account offset its own `sdk_parity_fixtures_v2` emits; `max_mark_age_slots` = block
//! byte 24, `V2Block::decode`), and the magic is checked first.
//!
//! Usage (raw account data files, e.g. `solana account <PK> --output-file m.bin`):
//!   cargo run --example preflight_v22 --features devnet -- --market m.bin \
//!       [--matcher-ctx <asset_index>=ctx.bin]... [--json]
//!       [--max-leverage-x100 300] [--max-staleness-secs 30] [--oracle pyth|any]
//!       [--oi-cap-q-max <Q>] [--max-front-bps 0] [--resolve-stale-max-slots <slots>]
//!       [--max-mark-age-slots <slots>] [--no-matcher]
//! Exit code: 0 = every check PASS or WARN, 1 = at least one FAIL, 2 = usage / decode error.
//!
//! Defaults are the devnet wave-1 config (v22-launch-opinions-2026-12-08: SOL single-asset,
//! Pyth, 3x, fronting 0). This tool only reads bytes; it never signs or sends anything.

use percolator::{AssetLifecycleV16, MarketModeV16};
use percolator_prog::constants::{ORACLE_MODE_AUTH_MARK, ORACLE_MODE_EWMA_MARK, ORACLE_MODE_HYBRID_AFTER_HOURS, ORACLE_MODE_MANUAL};
use percolator_prog::state;

/// Program bounds for `ConfigurePermissionlessResolve` (tag 38), quoted for the report only.
/// The program enforces them; a decoded value outside them would be a decode-level anomaly.
const RESOLVE_STALE_MIN_SLOTS: u64 = 9_000;
const MATCHER_MAGIC: u64 = 0x5045_5243_4d41_5443;
const MATCHER_CTX_VAMM_OFFSET: usize = 64;
const MATCHER_V2_BLOCK_ACCOUNT_OFFSET: usize = MATCHER_CTX_VAMM_OFFSET + 178;
const MATCHER_V2_BLOCK_VERSION: u8 = 1;
const MATCHER_V2_MAX_MARK_AGE_AT: usize = 24;
const MATCHER_EXT_MODE_V1: u8 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Verdict {
    Pass,
    Warn,
    Fail,
}

struct Report {
    rows: Vec<(String, &'static str, Verdict, String)>,
}

impl Report {
    fn add(&mut self, scope: impl Into<String>, check: &'static str, v: Verdict, detail: impl Into<String>) {
        self.rows.push((scope.into(), check, v, detail.into()));
    }
    fn check(&mut self, scope: &str, check: &'static str, ok: bool, detail: impl Into<String>) {
        self.add(scope, check, if ok { Verdict::Pass } else { Verdict::Fail }, detail);
    }
    fn failed(&self) -> bool {
        self.rows.iter().any(|r| r.2 == Verdict::Fail)
    }
}

struct Opts {
    market: String,
    matcher_ctx: Vec<(usize, String)>,
    json: bool,
    max_leverage_x100: u64,
    max_staleness_secs: u64,
    oracle_pyth: bool,
    oi_cap_q_max: Option<u128>,
    max_front_bps: u64,
    resolve_stale_max_slots: Option<u64>,
    max_mark_age_slots: Option<u64>,
    no_matcher: bool,
}

fn usage(msg: &str) -> ! {
    eprintln!("preflight_v22: {msg}\n(see the header of examples/preflight_v22.rs)");
    std::process::exit(2)
}

fn parse() -> Opts {
    let mut o = Opts {
        market: String::new(),
        matcher_ctx: Vec::new(),
        json: false,
        max_leverage_x100: 300,
        max_staleness_secs: 30,
        oracle_pyth: true,
        oi_cap_q_max: None,
        max_front_bps: 0,
        resolve_stale_max_slots: None,
        max_mark_age_slots: None,
        no_matcher: false,
    };
    let mut it = std::env::args().skip(1);
    let num = |v: Option<String>, k: &str| -> u128 {
        v.unwrap_or_else(|| usage(&format!("{k} needs a value")))
            .replace('_', "")
            .parse()
            .unwrap_or_else(|_| usage(&format!("{k}: not a number")))
    };
    while let Some(a) = it.next() {
        match a.as_str() {
            "--market" => o.market = it.next().unwrap_or_else(|| usage("--market needs a path")),
            "--matcher-ctx" => {
                let v = it.next().unwrap_or_else(|| usage("--matcher-ctx needs <asset>=<path>"));
                let (i, p) = v.split_once('=').unwrap_or_else(|| usage("--matcher-ctx needs <asset>=<path>"));
                o.matcher_ctx.push((i.parse().unwrap_or_else(|_| usage("bad asset index")), p.to_string()));
            }
            "--json" => o.json = true,
            "--no-matcher" => o.no_matcher = true,
            "--max-leverage-x100" => o.max_leverage_x100 = num(it.next(), &a) as u64,
            "--max-staleness-secs" => o.max_staleness_secs = num(it.next(), &a) as u64,
            "--oi-cap-q-max" => o.oi_cap_q_max = Some(num(it.next(), &a)),
            "--max-front-bps" => o.max_front_bps = num(it.next(), &a) as u64,
            "--resolve-stale-max-slots" => o.resolve_stale_max_slots = Some(num(it.next(), &a) as u64),
            "--max-mark-age-slots" => o.max_mark_age_slots = Some(num(it.next(), &a) as u64),
            "--oracle" => {
                o.oracle_pyth = match it.next().as_deref() {
                    Some("pyth") => true,
                    Some("any") => false,
                    _ => usage("--oracle pyth|any"),
                }
            }
            "-h" | "--help" => usage("help"),
            other => usage(&format!("unknown argument {other}")),
        }
    }
    if o.market.is_empty() {
        usage("--market is required");
    }
    if o.max_leverage_x100 == 0 {
        usage("--max-leverage-x100 must be > 0");
    }
    o
}

fn oracle_mode_name(m: u8) -> &'static str {
    match m {
        ORACLE_MODE_MANUAL => "Manual",
        ORACLE_MODE_HYBRID_AFTER_HOURS => "Hybrid(feeds)",
        ORACLE_MODE_EWMA_MARK => "EwmaMark",
        ORACLE_MODE_AUTH_MARK => "AuthMark",
        _ => "unknown",
    }
}

fn main() {
    let o = parse();
    let data = std::fs::read(&o.market).unwrap_or_else(|e| usage(&format!("read {}: {e}", o.market)));
    let (cfg, mode, max_slots, capacity) = state::read_market_config_mode_and_capacity(&data)
        .unwrap_or_else(|e| usage(&format!("not a v2.2 market account (read_market_config_mode_and_capacity: {e:?})")));
    let (_, group) = state::read_market_boxed(&data)
        .unwrap_or_else(|e| usage(&format!("market decode failed (read_market_boxed: {e:?})")));
    let mut r = Report { rows: Vec::new() };
    let m = "market";

    r.check(m, "market mode Live", mode == MarketModeV16::Live, format!("{mode:?}"));
    r.add(m, "slots", Verdict::Pass, format!("max_market_slots {max_slots}, capacity {capacity}, account {} B", data.len()));

    // (3) permissionless resolve-stale: 0 = OFF (readiness A1-03: exits then depend on the admin).
    let rs = cfg.permissionless_resolve_stale_slots;
    let rs_ok = rs >= RESOLVE_STALE_MIN_SLOTS && o.resolve_stale_max_slots.map_or(true, |mx| rs <= mx);
    r.check(
        m,
        "resolve-stale range",
        rs_ok,
        format!(
            "permissionless_resolve_stale_slots {rs} (0 = off; program bounds {RESOLVE_STALE_MIN_SLOTS}..=6_480_000{})",
            o.resolve_stale_max_slots.map_or(String::new(), |mx| format!("; operator max {mx}"))
        ),
    );
    // (4) force-close delay.
    r.check(m, "force-close delay != 0", cfg.force_close_delay_slots != 0, format!("force_close_delay_slots {}", cfg.force_close_delay_slots));

    // (6) IM vs beta leverage. leverage_x100 = 1e6 / IM_bps.
    let im = group.config.initial_margin_bps;
    let mm = group.config.maintenance_margin_bps;
    let lev_ok = im > 0 && (im as u128) * (o.max_leverage_x100 as u128) >= 1_000_000;
    r.check(
        m,
        "IM <= beta leverage",
        lev_ok && mm <= im,
        format!(
            "initial_margin_bps {im} (= {:.2}x), maintenance_margin_bps {mm}; beta max {:.2}x needs IM >= {} bps",
            if im > 0 { 10_000f64 / im as f64 } else { f64::INFINITY },
            o.max_leverage_x100 as f64 / 100.0,
            (1_000_000 + o.max_leverage_x100 - 1) / o.max_leverage_x100
        ),
    );

    // (7) fronting. This build has no front field (fronting R7 #419/#820 not merged).
    r.check(
        m,
        "max_front_bps",
        o.max_front_bps == 0,
        "this wrapper build has no fronting field: effective max_front_bps = 0 (devnet wave-1 requires 0)",
    );

    let ctx_files: std::collections::BTreeMap<usize, &String> = o.matcher_ctx.iter().map(|(i, p)| (*i, p)).collect();
    let mut live_assets = 0usize;
    for (i, asset) in group.assets.iter().enumerate() {
        let lifecycle = asset.lifecycle;
        if asset.market_id == 0 || matches!(lifecycle, AssetLifecycleV16::Disabled | AssetLifecycleV16::Retired) {
            continue;
        }
        live_assets += 1;
        let s = format!("asset {i} (market_id {}, {lifecycle:?})", asset.market_id);
        let prof = match state::read_asset_oracle_profile(&data, i) {
            Ok(p) => p,
            Err(e) => {
                r.add(&s, "oracle profile decode", Verdict::Fail, format!("{e:?}"));
                continue;
            }
        };
        let hybrid = prof.oracle_mode == ORACLE_MODE_HYBRID_AFTER_HOURS;
        r.check(
            &s,
            "oracle mode",
            !o.oracle_pyth || hybrid,
            format!("{} ({}){}", oracle_mode_name(prof.oracle_mode), prof.oracle_mode, if o.oracle_pyth { "; --oracle pyth requires Hybrid(feeds)" } else { "" }),
        );
        if hybrid {
            // (1) staleness, seconds. 0 is refused by the program for Hybrid, so 0 here is an anomaly.
            r.check(
                &s,
                "oracle staleness <= max",
                prof.max_staleness_secs != 0 && prof.max_staleness_secs <= o.max_staleness_secs,
                format!("max_staleness_secs {} (max {}); hybrid_soft_stale_slots {}", prof.max_staleness_secs, o.max_staleness_secs, prof.hybrid_soft_stale_slots),
            );
            // (2) confidence filter.
            r.check(&s, "conf_filter != 0", prof.conf_filter_bps != 0, format!("conf_filter_bps {}", prof.conf_filter_bps));
            let legs = prof.oracle_leg_count as usize;
            let feeds_set = legs > 0 && prof.oracle_leg_feeds.iter().take(legs).all(|f| f.iter().any(|b| *b != 0));
            r.check(&s, "price feed set", feeds_set, format!("oracle_leg_count {legs}"));
        } else {
            r.add(
                &s,
                "oracle staleness / conf",
                if o.oracle_pyth { Verdict::Fail } else { Verdict::Warn },
                format!("{}: the program requires staleness and conf_filter to be 0 in this mode; staleness is bounded only by resolve-stale and the matcher mark age", oracle_mode_name(prof.oracle_mode)),
            );
        }
        // (5) OI cap.
        match state::read_asset_risk_limits(&data, i) {
            Ok(lim) => {
                let cap = lim.side_oi_cap_q;
                let ok = cap != 0 && o.oi_cap_q_max.map_or(true, |mx| cap <= mx);
                r.check(
                    &s,
                    "OI cap per side",
                    ok,
                    format!(
                        "side_oi_cap_q {cap} (0 = engine MAX_OI_SIDE_Q 1e14, i.e. uncapped){}",
                        o.oi_cap_q_max.map_or(String::new(), |mx| format!("; operator max {mx}"))
                    ),
                );
                // (8a) the wrapper must send the mark slot or the matcher's mark-age check is inert.
                r.check(
                    &s,
                    "matcher ext mode (mark slot sent)",
                    o.no_matcher || lim.matcher_ext_mode == MATCHER_EXT_MODE_V1,
                    format!("matcher_ext_mode {} (1 = mark_slot sent to the matcher)", lim.matcher_ext_mode),
                );
            }
            Err(e) => r.add(&s, "risk limits decode", Verdict::Fail, format!("{e:?}")),
        }
        // (6b) leverage tiers.
        match state::read_asset_growth(&data, i, im) {
            Ok(Some(g)) => {
                let t = g.tier_table_x100();
                let ok = t.iter().all(|x| (*x as u64) <= o.max_leverage_x100);
                r.check(&s, "tiers <= beta leverage", ok, format!("tier_table_x100 {t:?} (max {})", o.max_leverage_x100));
            }
            Ok(None) => r.add(&s, "tiers <= beta leverage", Verdict::Pass, "growth tiers off (IM governs)"),
            Err(e) => r.add(&s, "growth decode", Verdict::Fail, format!("{e:?}")),
        }
        // (8b) matcher context: mark age > 0.
        if o.no_matcher {
            r.add(&s, "matcher mark age > 0", Verdict::Warn, "skipped (--no-matcher)");
        } else if let Some(p) = ctx_files.get(&i) {
            match std::fs::read(p) {
                Ok(c) => {
                    let magic_ok = c.len() >= MATCHER_CTX_VAMM_OFFSET + 8
                        && u64::from_le_bytes(c[MATCHER_CTX_VAMM_OFFSET..MATCHER_CTX_VAMM_OFFSET + 8].try_into().unwrap()) == MATCHER_MAGIC;
                    let b = MATCHER_V2_BLOCK_ACCOUNT_OFFSET;
                    let has_block = c.len() >= b + MATCHER_V2_MAX_MARK_AGE_AT + 2;
                    let ver = if has_block { c[b] } else { 0 };
                    let age = if has_block {
                        u16::from_le_bytes([c[b + MATCHER_V2_MAX_MARK_AGE_AT], c[b + MATCHER_V2_MAX_MARK_AGE_AT + 1]]) as u64
                    } else {
                        0
                    };
                    let ok = magic_ok && ver == MATCHER_V2_BLOCK_VERSION && age > 0 && o.max_mark_age_slots.map_or(true, |mx| age <= mx);
                    r.check(
                        &s,
                        "matcher mark age > 0",
                        ok,
                        format!("{p}: magic {}, v2 block_version {ver} (want 1), max_mark_age_slots {age}{}", if magic_ok { "ok" } else { "BAD" }, o.max_mark_age_slots.map_or(String::new(), |mx| format!(" (max {mx})"))),
                    );
                }
                Err(e) => r.add(&s, "matcher mark age > 0", Verdict::Fail, format!("read {p}: {e}")),
            }
        } else {
            r.add(&s, "matcher mark age > 0", Verdict::Fail, "no --matcher-ctx given for this asset");
        }
    }
    r.check(m, "at least one live asset", live_assets > 0, format!("{live_assets} live asset(s)"));

    if o.json {
        let rows: Vec<String> = r
            .rows
            .iter()
            .map(|(sc, c, v, d)| {
                format!(
                    "{{\"scope\":{:?},\"check\":{:?},\"verdict\":\"{:?}\",\"detail\":{:?}}}",
                    sc, c, v, d
                )
            })
            .collect();
        println!("{{\"market\":{:?},\"fail\":{},\"rows\":[{}]}}", o.market, r.failed(), rows.join(","));
    } else {
        for (sc, c, v, d) in &r.rows {
            let tag = match v {
                Verdict::Pass => "PASS",
                Verdict::Warn => "WARN",
                Verdict::Fail => "FAIL",
            };
            println!("{tag}  {sc:<40} {c:<34} {d}");
        }
        println!("{}", if r.failed() { "PREFLIGHT: FAIL" } else { "PREFLIGHT: PASS" });
    }
    std::process::exit(if r.failed() { 1 } else { 0 });
}
