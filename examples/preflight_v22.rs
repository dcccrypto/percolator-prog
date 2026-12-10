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
//!       [--lp-portfolio <asset>=lp.bin]... [--now-slot <slot>] [--print-lp-portfolios] [--print-matcher-ctx]
//! J4/J5 checks (evidence: ~/jobs-1209/job4-5-REPORT.md): J45-DEPTH-CAP / J45-DEPTH-NONE / J45-SPREAD /
//! J45-CAP-SLOT. J45-DEPTH-CAP needs C_m, which is NOT in the market account: it is the vault LP
//! portfolio's conservative equity, so pass the LP portfolio account (`--lp-portfolio`;
//! scripts/preflight-v22.sh fetches it). Without it the check is WARN "C_m not decoded".
//! Exit code: 0 = every check PASS or WARN, 1 = at least one FAIL, 2 = usage / decode error.
//!
//! Defaults are the devnet wave-1 config (v22-launch-opinions-2026-12-08: SOL single-asset,
//! Pyth, 3x, fronting 0). This tool only reads bytes; it never signs or sends anything.

use percolator::{AssetLifecycleV16, MarketModeV16};
use percolator_prog::constants::{ORACLE_MODE_AUTH_MARK, ORACLE_MODE_EWMA_MARK, ORACLE_MODE_HYBRID_AFTER_HOURS, ORACLE_MODE_MANUAL};
use percolator_prog::growth_v19;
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
    lp_portfolio: Vec<(usize, String)>,
    now_slot: Option<u64>,
    print_lp_portfolios: bool,
    print_matcher_ctx: bool,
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
        lp_portfolio: Vec::new(),
        now_slot: None,
        print_lp_portfolios: false,
        print_matcher_ctx: false,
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
            "--lp-portfolio" => {
                let v = it.next().unwrap_or_else(|| usage("--lp-portfolio needs <asset>=<path>"));
                let (i, p) = v.split_once('=').unwrap_or_else(|| usage("--lp-portfolio needs <asset>=<path>"));
                o.lp_portfolio.push((i.parse().unwrap_or_else(|_| usage("bad asset index")), p.to_string()));
            }
            "--now-slot" => o.now_slot = Some(num(it.next(), &a) as u64),
            "--print-lp-portfolios" => o.print_lp_portfolios = true,
            "--print-matcher-ctx" => o.print_matcher_ctx = true,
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


// ---- J4/J5 pure decision functions (evidence: ~/jobs-1209/job4-5-REPORT.md) ----

/// kappa_eff cap of the rc23 depth rule, in bps of 10_000 (0.0253; J4 section 0 "N_cap" row).
const J45_KAPPA_EFF_BPS: u128 = 253;
/// Minimum matcher base spread + trading fee per side, bps (J5: 3x-vol SOL loses 1,266 bps/day at 20).
const J45_MIN_SPREAD_PLUS_FEE_BPS: u64 = 35;
/// Matcher ctx: trading_fee_bps u32 at CTX_VAMM_OFFSET + 48, base_spread_bps u32 at + 52
/// (the matcher's own layout; same offsets j45/scripts/decode-markets.mts reads).
const MATCHER_TRADING_FEE_AT: usize = MATCHER_CTX_VAMM_OFFSET + 48;
const MATCHER_BASE_SPREAD_AT: usize = MATCHER_CTX_VAMM_OFFSET + 52;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum DepthCap {
    /// Not an AUTH_MARK market, or no depth source ever set, or the clamp is enforced.
    NotApplicable,
    /// C_m == 0: no LP, N_cap = 0.
    NoLp,
    /// C_m not supplied / not decodable.
    CmUnknown,
    Pass,
    Fail,
}

/// J45-DEPTH-CAP decision. Amounts in e6 USD. `n_cap_usd_e6` = lambda * C_m (None = C_m unknown),
/// `cap_depth_usd_e6` = the program's cap depth (0 when a depth source is set but nothing usable).
/// Fails when N_cap > 0.0253 * depth, i.e. n_cap * 10_000 > 253 * depth.
fn depth_cap_decision(auth_mark: bool, depth_set: bool, clamp: bool, n_cap_usd_e6: Option<u128>, cap_depth_usd_e6: u64) -> DepthCap {
    if !auth_mark || !depth_set || clamp {
        return DepthCap::NotApplicable;
    }
    match n_cap_usd_e6 {
        None => DepthCap::CmUnknown,
        Some(0) => DepthCap::NoLp,
        Some(n) => {
            if n.saturating_mul(10_000) > J45_KAPPA_EFF_BPS * cap_depth_usd_e6 as u128 {
                DepthCap::Fail
            } else {
                DepthCap::Pass
            }
        }
    }
}

/// J45-DEPTH-NONE: an AUTH_MARK market that never had a depth source (growth off counts as none).
fn depth_none_decision(auth_mark: bool, depth_set: bool) -> bool {
    auth_mark && !depth_set
}

/// J45-SPREAD: true (WARN) when spread + fee < 35 bps on an AUTH_MARK market.
fn spread_low(auth_mark: bool, spread_bps: u64, fee_bps: u64) -> bool {
    auth_mark && spread_bps.saturating_add(fee_bps) < J45_MIN_SPREAD_PLUS_FEE_BPS
}

/// J45-CAP-SLOT: seconds a 10% move takes at `cap` bps/slot, 2.5 slots/s: 1000 / (cap * 2.5).
/// None when cap is 0 (no move possible / program refuses 0).
fn secs_for_10pct(cap_bps_per_slot: u64) -> Option<f64> {
    if cap_bps_per_slot == 0 {
        None
    } else {
        Some(1000.0 / (cap_bps_per_slot as f64 * 2.5))
    }
}

fn usd(e6: u128) -> String {
    format!("${}.{:02}", e6 / 1_000_000, (e6 % 1_000_000) / 10_000)
}

/// Conservative LP equity (capital + min(pnl,0) + min(fee_credits,0), floored at 0), atoms.
fn conservative_equity(capital: u128, pnl: i128, fee_credits: i128) -> u128 {
    let e = capital as i128 + pnl.min(0) + fee_credits.min(0);
    if e > 0 { e as u128 } else { 0 }
}

fn read_ctx_u32(c: &[u8], at: usize) -> Option<u64> {
    c.get(at..at + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as u64)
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

    let lp_files: std::collections::BTreeMap<usize, &String> = o.lp_portfolio.iter().map(|(i, p)| (*i, p)).collect();
    if o.print_lp_portfolios {
        for (i, asset) in group.assets.iter().enumerate() {
            if asset.market_id == 0 {
                continue;
            }
            if let Ok(v) = state::read_asset_vault_lp(&data, i) {
                if v.vault_lp_portfolio != [0u8; 32] {
                    println!("{i}={}", solana_program::pubkey::Pubkey::new_from_array(v.vault_lp_portfolio));
                }
            }
        }
        return;
    }
    if o.print_matcher_ctx {
        for (i, p) in &o.lp_portfolio {
            if let Some(cfg) = std::fs::read(p).ok().and_then(|b| state::read_portfolio_matcher_config(&b).ok()) {
                println!("{i}={}", solana_program::pubkey::Pubkey::new_from_array(cfg.matcher_context));
            }
        }
        return;
    }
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

        // ---- J4/J5 manipulation + toxic-flow checks (read-only; evidence ~/jobs-1209/job4-5-REPORT.md) ----
        let auth_mark = prof.oracle_mode == ORACLE_MODE_AUTH_MARK;
        let growth = state::read_asset_growth(&data, i, im).ok().flatten();
        let depth_set = growth.as_ref().is_some_and(|g| growth_v19::depth_ever(g.depth_source) || growth_v19::depth_source_of(g.depth_source) != 0);
        // J45-DEPTH-CAP (J4: profitable pump once N_cap > ~0.28*depth at 30 bps pool fee; rc23 caps at 0.0253 only on band markets).
        if let Some(g) = growth.as_ref().filter(|_| auth_mark && depth_set) {
            let now = o.now_slot.unwrap_or_else(|| g.depth_slot.max(g.depth_last_good_slot));
            let fresh = growth_v19::fresh_depth_e6(g.depth_e6, g.depth_prev_e6, g.depth_slot, g.depth_source, now);
            let tw_min = g.depth_tw_min_e6();
            let fresh = growth_v19::usable_depth_e6(fresh, g.depth_last_good_e6, tw_min);
            let cap_depth = growth_v19::cap_depth_e6(g.depth_source, fresh, g.depth_last_good_e6, g.depth_last_good_slot, now, tw_min);
            let dec = growth_v19::collateral_decimals_of(g.collateral_decimals_p1) as u32;
            // C_m in atoms -> e6 USD (collateral is a USD stablecoin; depth_e6 is e6 USD).
            let c_m = lp_files.get(&i).and_then(|p| std::fs::read(p).ok()).and_then(|b| state::read_portfolio(&b).ok()).map(|pf| {
                let atoms = conservative_equity(pf.capital.into(), pf.pnl.into(), pf.fee_credits.into());
                if dec <= 6 { atoms * 10u128.pow(6 - dec) } else { atoms / 10u128.pow(dec - 6) }
            });
            // No vault-LP portfolio bound on the asset (pointer all zero) means no LP: C_m = 0.
            let c_m = c_m.or_else(|| state::read_asset_vault_lp(&data, i).ok().filter(|v| v.vault_lp_portfolio == [0u8; 32]).map(|_| 0));
            let n_cap = c_m.map(|c| c.saturating_mul(g.lambda_bps as u128) / 10_000);
            let clamp = growth_v19::clamp_enforced_for(group.config.band_bps, g.r_gap_bps);
            let depth_usd_e6 = cap_depth.unwrap_or(0);
            let depth_note = if cap_depth.is_none() { " (source set but no usable depth: treated as 0)" } else { "" };
            match depth_cap_decision(auth_mark, depth_set, clamp, n_cap, depth_usd_e6) {
                DepthCap::Fail => r.add(&s, "J45-DEPTH-CAP", Verdict::Fail, format!(
                    "off-band market: N_cap {} exceeds kappa_eff*depth {} (J4: profitable pump once N_cap > ~0.28*depth at 30 bps pool fee); depth {}{depth_note}, lambda {} bps, C_m {}, band_bps {}, clamp off",
                    usd(n_cap.unwrap()), usd(depth_usd_e6 as u128 * J45_KAPPA_EFF_BPS / 10_000), usd(depth_usd_e6 as u128), g.lambda_bps, usd(c_m.unwrap()), group.config.band_bps)),
                DepthCap::Pass => r.add(&s, "J45-DEPTH-CAP", Verdict::Pass, format!("N_cap {} <= kappa_eff*depth {} (depth {}{depth_note})", usd(n_cap.unwrap()), usd(depth_usd_e6 as u128 * J45_KAPPA_EFF_BPS / 10_000), usd(depth_usd_e6 as u128))),
                DepthCap::NoLp => r.add(&s, "J45-DEPTH-CAP", Verdict::Pass, format!("no LP (C_m 0, N_cap $0.00); depth {}{depth_note}", usd(depth_usd_e6 as u128))),
                DepthCap::CmUnknown => r.add(&s, "J45-DEPTH-CAP", Verdict::Warn, format!("C_m not decoded (no --lp-portfolio: it is the LP portfolio's equity, not in the market account), cannot compare N_cap to kappa_eff*depth {} (depth {}{depth_note})", usd(depth_usd_e6 as u128 * J45_KAPPA_EFF_BPS / 10_000), usd(depth_usd_e6 as u128))),
                DepthCap::NotApplicable => r.add(&s, "J45-DEPTH-CAP", Verdict::Pass, format!("clamp enforced (band_bps {}, r_gap {}): the program caps N_cap at kappa_eff*depth", group.config.band_bps, g.r_gap_bps)),
            }
        } else {
            let why = if !auth_mark { "not AUTH_MARK" } else { "no depth source ever set (see J45-DEPTH-NONE)" };
            r.add(&s, "J45-DEPTH-CAP", Verdict::Pass, format!("n/a: {why}"));
        }
        // J45-DEPTH-NONE (J4: with no depth source OI is bounded only by LP capital).
        if depth_none_decision(auth_mark, depth_set) {
            r.add(&s, "J45-DEPTH-NONE", Verdict::Warn, "no depth cap; OI bounded only by LP capital - confirm source pool is deep and multi-venue");
        } else {
            r.add(&s, "J45-DEPTH-NONE", Verdict::Pass, if auth_mark { "depth source set" } else { "n/a: not AUTH_MARK" });
        }
        // J45-SPREAD (J5: keeper-priced market needs spread+fee >= 35 bps; 3x-vol SOL loses 1,266 bps/day at 20).
        // Reads the matcher's base trading fee and base spread; the v2 block's adaptive fee_lo/fee_hi are not added.
        if !auth_mark {
            r.add(&s, "J45-SPREAD", Verdict::Pass, "n/a: not AUTH_MARK");
        } else {
            let ctx = ctx_files.get(&i).and_then(|p| std::fs::read(p).ok());
            let decoded = ctx.as_ref().and_then(|c| {
                let magic_ok = c.len() >= MATCHER_CTX_VAMM_OFFSET + 8
                    && u64::from_le_bytes(c[MATCHER_CTX_VAMM_OFFSET..MATCHER_CTX_VAMM_OFFSET + 8].try_into().unwrap()) == MATCHER_MAGIC;
                if !magic_ok { return None; }
                Some((read_ctx_u32(c, MATCHER_BASE_SPREAD_AT)?, read_ctx_u32(c, MATCHER_TRADING_FEE_AT)?))
            });
            match decoded {
                Some((sp, fee)) if spread_low(auth_mark, sp, fee) => r.add(&s, "J45-SPREAD", Verdict::Warn, format!("keeper-priced market: spread+fee {} bps < {J45_MIN_SPREAD_PLUS_FEE_BPS} (J5 3x-vol SOL loses 1,266 bps/day at 20); spread {sp} + fee {fee}", sp + fee)),
                Some((sp, fee)) => r.add(&s, "J45-SPREAD", Verdict::Pass, format!("spread+fee {} bps >= {J45_MIN_SPREAD_PLUS_FEE_BPS}; spread {sp} + fee {fee}", sp + fee)),
                None => r.add(&s, "J45-SPREAD", Verdict::Warn, "not decoded: no readable matcher ctx (no LP / no --matcher-ctx / bad magic); cannot check spread+fee >= 35 bps"),
            }
        }
        // J45-CAP-SLOT (INFO, J4 section 0: the per-slot cap sets how long a pump must be held).
        {
            let cap = group.config.max_price_move_bps_per_slot;
            let t = secs_for_10pct(cap).map_or("n/a".to_string(), |t| format!("{t:.0}"));
            r.add(&s, "J45-CAP-SLOT", Verdict::Pass, format!("INFO max_price_move_bps_per_slot {cap}; a 10% move takes {t} s (10% / (cap*2.5 per s))"));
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

#[cfg(test)]
mod tests {
    use super::*;

    const E6: u128 = 1_000_000;

    #[test]
    fn depth_cap_fails_above_kappa() {
        // depth $1,000 -> limit $25.30; N_cap $25.31 fails, $25.30 passes.
        assert_eq!(depth_cap_decision(true, true, false, Some(25_310_000), 1_000_000_000), DepthCap::Fail);
        assert_eq!(depth_cap_decision(true, true, false, Some(25_300_000), 1_000_000_000), DepthCap::Pass);
        // SOL-like: $1,250 LP vs $1,000 depth.
        assert_eq!(depth_cap_decision(true, true, false, Some(1250 * E6), 1_000_000_000), DepthCap::Fail);
    }

    #[test]
    fn depth_cap_edges() {
        assert_eq!(depth_cap_decision(true, true, false, Some(0), 1_000_000_000), DepthCap::NoLp);
        assert_eq!(depth_cap_decision(true, true, false, Some(0), 0), DepthCap::NoLp);
        assert_eq!(depth_cap_decision(true, true, true, Some(1250 * E6), 1_000_000), DepthCap::NotApplicable); // clamp on
        assert_eq!(depth_cap_decision(true, false, false, Some(1250 * E6), 0), DepthCap::NotApplicable); // never had depth
        assert_eq!(depth_cap_decision(false, true, false, Some(1250 * E6), 1), DepthCap::NotApplicable); // not AUTH_MARK
        assert_eq!(depth_cap_decision(true, true, false, None, 5), DepthCap::CmUnknown);
        // depth 0 with any LP: fails.
        assert_eq!(depth_cap_decision(true, true, false, Some(1), 0), DepthCap::Fail);
        // no overflow at extremes.
        assert_eq!(depth_cap_decision(true, true, false, Some(u128::MAX), u64::MAX), DepthCap::Fail);
    }

    #[test]
    fn depth_none() {
        assert!(depth_none_decision(true, false));
        assert!(!depth_none_decision(true, true));
        assert!(!depth_none_decision(false, false));
    }

    #[test]
    fn spread_threshold() {
        assert!(spread_low(true, 10, 10));
        assert!(spread_low(true, 17, 17));
        assert!(!spread_low(true, 18, 17));
        assert!(!spread_low(true, 35, 0));
        assert!(!spread_low(false, 0, 0));
        assert!(spread_low(true, 0, 0));
        assert!(!spread_low(true, u64::MAX, u64::MAX));
    }

    #[test]
    fn cap_slot_seconds() {
        assert_eq!(secs_for_10pct(0), None);
        assert_eq!(secs_for_10pct(1), Some(400.0));
        assert_eq!(secs_for_10pct(4), Some(100.0));
        assert_eq!(secs_for_10pct(10_000), Some(0.04));
    }

    #[test]
    fn equity_and_usd() {
        assert_eq!(conservative_equity(100, -30, -20), 50);
        assert_eq!(conservative_equity(100, 50, 5), 100);
        assert_eq!(conservative_equity(10, -30, 0), 0);
        assert_eq!(usd(1_250_043_800), "$1250.04");
    }
}
