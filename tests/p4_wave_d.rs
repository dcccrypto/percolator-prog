// Phase 4 Wave D item 6 (insurance units, tag 116; G9 backstop, tag 111) and bound-vault item 5 checks.
// P3 harness COPIED UNCHANGED from tests/p3_senior_draw.rs lines 1-1470 (struct P3, q1_world,
// underwater_world, ...); new tests at the end of this file.
//! P3 senior-draw FINAL acceptance tests (2026-09-30).
//!
//! The P3 harness below (struct `P3` and its helpers, `q1_world`, `lossrule_exit`, ...) is COPIED
//! UNCHANGED from the independent lane's `tests/indep_p3_f14q.rs` @ c91f36b7 (credit: independent
//! test lane); its own #[test]s are disabled here (they run from the lane's file). New tests are at
//! the end of this file. Run with INDEP_WRAPPER_SO=target/deploy/percolator_prog.so.
#![cfg(not(kani))]
#![allow(dead_code, unused_imports, unused_variables, unused_mut, clippy::all)]
//! INDEPENDENT SUITE (2026-09-30) — P3 security items F14-Q1 / F14-Q2 (Sentinel), written from the
//! security finding text, not the fix:
//!   Q1: bound-vault NAV = per-domain NAV with impairment FLOORED at each domain's principal, then
//!       SUMMED — overstates cover when one domain's impairment > its principal while the other is
//!       positive. Required: every NAV consumer (97, Live 102, 77, 75) behaves as if
//!       cover = min(floored NAV, physical backing).
//!   Q2: tag 94 refuses a vault-LP bind on a multi-asset market; activating a second asset on a
//!       market with a bound vault is refused.
//! P3 helpers copied from indep_p1p3_combined.rs (07a1d0eb+ auto-pin flow).
mod indep_harness;
#[path = "support/fill_events.rs"]
mod fill_events;

use indep_harness::*;
use percolator::POS_SCALE;
use percolator_prog::{ix::CrankObservationHint, ix::Instruction as ProgInstruction, state};
use solana_sdk::{
    account::Account,
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    signature::{Keypair, Signer},
};

const PRICE: u64 = 1_000_000;
const DEAD: u128 = 1_000;

fn p3_so() -> std::path::PathBuf {
    std::env::var_os("INDEP_WRAPPER_SO")
        .map(Into::into)
        // v2.2 (security review, "fixture skew"): default to THIS tree's SBF build. The old
        // default, a pinned prebuilt ~/wt-indep/p3-so/current.so, was a v2.1 program that
        // correctly refuses the v2.2-sized market account this harness creates.
        .unwrap_or_else(|| std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/deploy/percolator_prog.so"))
}

// #569 / D22: a vault BOUND as the vault LP must carry a redemption cooldown of at least
// MIN_BOUND_VAULT_REDEMPTION_COOLDOWN_SLOTS (150). Harness change only: the vault is created
// with that cooldown and an ExecuteRedemption first lets the clock pass request + cooldown
// (it used to run in the request's slot at cooldown 0). No assertion is changed.
const BOUND_COOLDOWN: u64 = percolator_prog::constants::MIN_BOUND_VAULT_REDEMPTION_COOLDOWN_SLOTS;
thread_local! { static LAST_REQ_SLOT: std::cell::Cell<u64> = std::cell::Cell::new(0); }
fn bound_cooldown_note(svm: &litesvm::LiteSVM) {
    LAST_REQ_SLOT.with(|c| c.set(svm.get_sysvar::<solana_sdk::clock::Clock>().slot));
}
fn bound_cooldown_wait(svm: &mut litesvm::LiteSVM) {
    let need = LAST_REQ_SLOT.with(|c| c.get()) + BOUND_COOLDOWN;
    if svm.get_sysvar::<solana_sdk::clock::Clock>().slot < need {
        svm.warp_to_slot(need);
    }
}

struct P3 {
    env: V16CuEnv,
    matcher: Pubkey,
    registry: Pubkey,
    lp_mint: Pubkey,
    escrow: Pubkey,
    ledger0: Pubkey,
    ledger1: Pubkey,
    state_pda: Pubkey,
    lp: Pubkey,
    ctx: Pubkey,
    delegate: Pubkey,
    upgrade: Keypair,
    program_data: Pubkey,
    minted: u128,
    tokens: Vec<Pubkey>,
}

fn raw(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend_from_slice(body);
    v
}

impl P3 {
    fn send_raw(&mut self, data: Vec<u8>, metas: Vec<AccountMeta>, signers: &[&Keypair]) -> Result<u64, String> {
        self.env.svm.expire_blockhash();
        let ix = Instruction { program_id: self.env.program_id, accounts: metas, data };
        send_raw_tx(&mut self.env.svm, &self.env.payer.insecure_clone(), ix, signers)
    }
    fn send(&mut self, ix: ProgInstruction, metas: Vec<AccountMeta>, signers: &[&Keypair]) -> Result<u64, String> {
        self.env.svm.expire_blockhash();
        self.env.send(ix, metas, signers)
    }
    fn token(&mut self, owner: Pubkey, amount: u64) -> Pubkey {
        let k = self.env.token_account_for_mint(self.env.mint, owner, amount);
        self.minted += amount as u128;
        self.tokens.push(k);
        k
    }
    fn lp_share_ata(&mut self, owner: Pubkey) -> Pubkey {
        self.env.token_account_for_mint(self.lp_mint, owner, 0)
    }
    fn tok(&self, k: &Pubkey) -> u64 {
        self.env.token_amount(*k)
    }
    fn state(&self) -> Vec<u8> {
        self.env.svm.get_account(&self.state_pda).map(|a| a.data).unwrap_or_default()
    }
    fn c(&self) -> u128 {
        u128::from_le_bytes(self.state()[144..160].try_into().unwrap())
    }
    fn lp_state(&self) -> state::PortfolioAccountV16 {
        self.env.portfolio_state(self.lp)
    }
    fn slot(&self) -> u64 {
        self.env.svm.get_sysvar::<solana_sdk::clock::Clock>().slot
    }

    fn new() -> Self {
        Self::new_with_matcher(None)
    }

    /// `matcher_override`: mount the vault-LP matcher at this id instead of the canonical one.
    /// With `PIN_FLAVOUR=1` the canonical matcher is the pinned placeholder `[0xA3; 32]`.
    fn new_with_matcher(matcher_override: Option<Pubkey>) -> Self {
        std::env::set_var("INDEP_WRAPPER_SO", p3_so());
        let mut params = market_params();
        params.max_portfolio_assets = CAP.with(|c| c.get());
        let mut env = V16CuEnv::new_with_init_params(params);
        // 07a1d0eb auto-pin: vault LP matcher must be CANONICAL_VAULT_LP_MATCHER_PROGRAM.
        let canonical = if std::env::var("PIN_FLAVOUR").as_deref() == Ok("1") {
            Pubkey::new_from_array([0xA3; 32])
        } else {
            Pubkey::new_from_array(percolator_prog::constants::CANONICAL_VAULT_LP_MATCHER_PROGRAM.to_bytes())
        };
        let matcher = matcher_override.unwrap_or(if std::env::var("P3_LEGACY_BIND").map_or(false, |v| v == "1") { Pubkey::new_unique() } else { canonical });
        let bytes = std::fs::read(matcher_program_path()).expect("matcher so");
        env.svm.add_program(matcher, &bytes);
        env.svm.warp_to_slot(1);
        env.configure_auth_mark_for_asset_as_admin(0, 1, PRICE);
        let pid = env.program_id;
        let market = env.market;
        let (registry, _) = state::derive_lp_vault_registry(&pid, &market);
        let (lp_mint, _) = state::derive_lp_vault_mint(&pid, &market);
        let (escrow, _) = state::derive_lp_escrow(&pid, &market);
        let ledger0 = state::derive_lp_backing_ledger(&pid, &market, 0).0;
        let ledger1 = state::derive_lp_backing_ledger(&pid, &market, 1).0;
        let state_pda = Pubkey::find_program_address(&[b"vault_lp", market.as_ref()], &pid).0;
        // upgrade authority mock (same ProgramData shape as tests/v16_cu.rs tag-85 fixture)
        let upgrade = Keypair::new();
        env.svm.airdrop(&upgrade.pubkey(), 1_000_000_000).unwrap();
        let program_data = Pubkey::find_program_address(&[pid.as_ref()], &solana_sdk::bpf_loader_upgradeable::id()).0;
        let mut pd = vec![0u8; 45];
        pd[0..4].copy_from_slice(&3u32.to_le_bytes());
        pd[12] = 1;
        pd[13..45].copy_from_slice(upgrade.pubkey().as_ref());
        env.svm
            .set_account(program_data, Account { lamports: 1_000_000_000, data: pd, owner: solana_sdk::bpf_loader_upgradeable::id(), executable: false, rent_epoch: 0 })
            .unwrap();
        let vault = env.vault;
        P3 {
            env,
            matcher,
            registry,
            lp_mint,
            escrow,
            ledger0,
            ledger1,
            state_pda,
            lp: Pubkey::default(),
            ctx: Pubkey::default(),
            delegate: Pubkey::default(),
            upgrade,
            program_data,
            minted: 0,
            tokens: vec![vault],
        }
    }

    fn create_vault(&mut self) {
        let admin = self.env.admin.insecure_clone();
        let (m, r, mint) = (self.env.market, self.registry, self.lp_mint);
        self.send(
            ProgInstruction::CreateLpVault { fee_share_bps: 0, redemption_cooldown_slots: BOUND_COOLDOWN, oi_reservation_threshold_bps: 0, domain: 0 },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(r, false),
                AccountMeta::new(mint, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(self.env.mint, false), // [6] collateral mint (prog#542)
            ],
            &[&admin],
        )
        .expect("74 CreateLpVault");
    }

    /// 75 Earn deposit; bound tail per §0.3 when `bound`.
    fn earn_deposit(&mut self, who: &Keypair, amount: u64, bound: bool) -> Result<Pubkey, String> {
        self.env.ensure_signer_account(who.pubkey());
        let ata = self.lp_share_ata(who.pubkey());
        let src = self.token(who.pubkey(), amount);
        let mut metas = vec![
            AccountMeta::new(who.pubkey(), true),
            AccountMeta::new(self.env.market, false),
            AccountMeta::new(self.registry, false),
            AccountMeta::new(self.lp_mint, false),
            AccountMeta::new(ata, false),
            AccountMeta::new(src, false),
            AccountMeta::new(self.env.vault, false),
            AccountMeta::new(self.ledger0, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            AccountMeta::new(self.ledger1, false),
        ];
        if bound {
            metas.push(AccountMeta::new(self.state_pda, false));
            metas.push(AccountMeta::new(self.lp, false));
        }
        self.send(ProgInstruction::DepositToLpVault { amount: amount as u128, domain: 0 }, metas, &[who]).map(|_| ata)
    }

    fn request_redeem(&mut self, who: &Keypair, ata: Pubkey, shares: u128) -> Result<u64, String> {
        let red = state::derive_lp_redemption(&self.env.program_id, &self.registry, &who.pubkey()).0;
        let metas = vec![
            AccountMeta::new(who.pubkey(), true),
            AccountMeta::new(self.registry, false),
            AccountMeta::new(self.lp_mint, false),
            AccountMeta::new(ata, false),
            AccountMeta::new(self.escrow, false),
            AccountMeta::new(red, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
        ];
        let r = self.send(ProgInstruction::RequestRedeemLpSharesV22 { shares, min_payout_atoms: 1, keeper_ok: 0 }, metas, &[who]);
        if r.is_ok() { bound_cooldown_note(&self.env.svm); }
        r
    }

    fn execute_redeem(&mut self, who: &Keypair, bound: bool) -> (Pubkey, Result<u64, String>) {
        let red = state::derive_lp_redemption(&self.env.program_id, &self.registry, &who.pubkey()).0;
        let dest = self.token(who.pubkey(), 0);
        let payer = self.env.payer.pubkey();
        let mut metas = vec![
            AccountMeta::new(payer, true),
            AccountMeta::new(self.env.market, false),
            AccountMeta::new(self.registry, false),
            AccountMeta::new(red, false),
            AccountMeta::new(self.lp_mint, false),
            AccountMeta::new(self.escrow, false),
            AccountMeta::new(self.env.vault, false),
            AccountMeta::new_readonly(self.env.vault_authority, false),
            AccountMeta::new(self.ledger0, false),
            AccountMeta::new(dest, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(self.ledger1, false),
            AccountMeta::new(who.pubkey(), false),
        ];
        if bound {
            metas.push(AccountMeta::new(self.state_pda, false));
            metas.push(AccountMeta::new(self.lp, false));
        }
        bound_cooldown_wait(&mut self.env.svm);
        let r = self.send(ProgInstruction::ExecuteRedemption { domain: 0 }, metas, &[]);
        (dest, r)
    }

    /// 94 InitVaultLp (marketauth).
    fn init_vault_lp(&mut self, signer: &Keypair, floor_bps: u16) -> Result<u64, String> {
        // #684: the LP portfolio signs tag 94 (D26).
        let lp_kp = Keypair::new();
        let lp = lp_kp.pubkey();
        let len = self.env.portfolio_account_len;
        let pid = self.env.program_id;
        self.env.svm.set_account(lp, Account { lamports: 1_000_000_000, data: vec![0; len], owner: pid, executable: false, rent_epoch: 0 }).unwrap();
        self.lp = lp;
        let metas = vec![
            AccountMeta::new(signer.pubkey(), true),
            AccountMeta::new(self.env.market, false),
            AccountMeta::new(self.registry, false),
            AccountMeta::new(self.state_pda, false),
            AccountMeta::new(lp, true),
            AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            AccountMeta::new(self.ledger0, false),
            AccountMeta::new(self.ledger1, false),
        ];
        let mut metas = metas;
        if !std::env::var("P3_LEGACY_BIND").map_or(false, |v| v == "1") {
            // 07a1d0eb auto-pin tail: [8] canonical matcher, [9] ctx (w, zeroed, matcher-owned),
            // [10] delegate ["matcher", market, lp, registry, matcher, ctx].
            let ctx = Pubkey::new_unique();
            self.env.svm.set_account(ctx, Account { lamports: 1_000_000_000, data: vec![0; 320], owner: self.matcher, executable: false, rent_epoch: 0 }).unwrap();
            let delegate = Pubkey::find_program_address(
                &[b"matcher", self.env.market.as_ref(), self.lp.as_ref(), self.registry.as_ref(), self.matcher.as_ref(), ctx.as_ref()],
                &self.env.program_id,
            )
            .0;
            self.env.svm.set_account(delegate, Account { lamports: 1_000_000_000, data: vec![], owner: Pubkey::default(), executable: false, rent_epoch: 0 }).unwrap();
            self.ctx = ctx;
            self.delegate = delegate;
            metas.push(AccountMeta::new_readonly(self.matcher, false));
            metas.push(AccountMeta::new(ctx, false));
            metas.push(AccountMeta::new_readonly(delegate, false));
        }
        self.send_raw(raw(94, &floor_bps.to_le_bytes()), metas, &[signer, &lp_kp])
    }

    /// 99 SetVaultLpRisk.
    fn set_risk(&mut self, signer: &Keypair, lev_max_bps: u32) -> Result<u64, String> {
        let mut b = Vec::new();
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&0u64.to_le_bytes()); // skew slope
        b.extend_from_slice(&0u64.to_le_bytes()); // skew max
        b.extend_from_slice(&0u128.to_le_bytes()); // lev cap (off)
        b.extend_from_slice(&0u16.to_le_bytes()); // lev max imr
        b.extend_from_slice(&lev_max_bps.to_le_bytes());
        b.extend_from_slice(self.matcher.as_ref());
        let metas = vec![AccountMeta::new(signer.pubkey(), true), AccountMeta::new_readonly(self.program_data, false), AccountMeta::new(self.env.market, false)];
        self.send_raw(raw(99, &b), metas, &[signer])
    }

    /// 95 VaultLpSetMatcher (passive kind 0, finite caps).
    fn set_matcher(&mut self, signer: &Keypair) -> Result<u64, String> {
        let ctx = Pubkey::new_unique();
        self.env.svm.set_account(ctx, Account { lamports: 1_000_000_000, data: vec![0; 320], owner: self.matcher, executable: false, rent_epoch: 0 }).unwrap();
        let delegate = Pubkey::find_program_address(
            &[b"matcher", self.env.market.as_ref(), self.lp.as_ref(), self.registry.as_ref(), self.matcher.as_ref(), ctx.as_ref()],
            &self.env.program_id,
        )
        .0;
        self.env.svm.set_account(delegate, Account { lamports: 1_000_000_000, data: vec![], owner: Pubkey::default(), executable: false, rent_epoch: 0 }).unwrap();
        self.ctx = ctx;
        self.delegate = delegate;
        let (_, seq, _) = self.env.portfolio_identity(self.lp);
        let fr = state::read_market_asset_generation_frontier(&self.env.svm.get_account(&self.env.market).unwrap().data).unwrap();
        let mut b = Vec::new();
        b.extend_from_slice(&seq.to_le_bytes());
        b.extend_from_slice(&fr.to_le_bytes());
        b.extend_from_slice(&10_000u16.to_le_bytes());
        b.extend_from_slice(&u64::MAX.to_le_bytes());
        b.push(0); // kind passive
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&100u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u128.to_le_bytes());
        b.extend_from_slice(&(1_000 * POS_SCALE).to_le_bytes()); // max_fill
        b.extend_from_slice(&(1_000 * POS_SCALE).to_le_bytes()); // max_inventory
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        let metas = vec![
            AccountMeta::new(signer.pubkey(), true),
            AccountMeta::new_readonly(self.program_data, false),
            AccountMeta::new_readonly(self.env.market, false),
            AccountMeta::new_readonly(self.state_pda, false),
            AccountMeta::new(self.lp, false),
            AccountMeta::new_readonly(self.matcher, false),
            AccountMeta::new(ctx, false),
            AccountMeta::new_readonly(delegate, false),
        ];
        self.send_raw(raw(95, &b), metas, &[signer])
    }

    /// 96 DepositJuniorTranche.
    fn junior_deposit(&mut self, who: &Keypair, amount: u64) -> Result<u64, String> {
        let src = self.token(who.pubkey(), amount);
        let metas = vec![
            AccountMeta::new(who.pubkey(), true),
            AccountMeta::new(self.env.market, false),
            AccountMeta::new(self.state_pda, false),
            AccountMeta::new(self.lp, false),
            AccountMeta::new(src, false),
            AccountMeta::new(self.env.vault, false),
            AccountMeta::new_readonly(spl_token::ID, false),
        ];
        self.send_raw(raw(96, &(amount as u128).to_le_bytes()), metas, &[who])
    }

    /// 97 WithdrawJuniorTranche; returns (dest, result).
    fn junior_withdraw(&mut self, who: &Keypair, dest_owner: Pubkey, amount: u128) -> (Pubkey, Result<u64, String>) {
        let dest = self.token(dest_owner, 0);
        let metas = vec![
            AccountMeta::new(who.pubkey(), true),
            AccountMeta::new(self.env.market, false),
            AccountMeta::new_readonly(self.registry, false),
            AccountMeta::new(self.state_pda, false),
            AccountMeta::new(self.lp, false),
            AccountMeta::new(self.ledger0, false),
            AccountMeta::new(self.ledger1, false),
            AccountMeta::new(dest, false),
            AccountMeta::new(self.env.vault, false),
            AccountMeta::new_readonly(self.env.vault_authority, false),
            AccountMeta::new_readonly(spl_token::ID, false),
        ];
        let r = self.send_raw(raw(97, &amount.to_le_bytes()), metas, &[who]);
        (dest, r)
    }

    /// 101 VaultLpSettleResolved.
    fn settle_resolved(&mut self, junior_owner: Pubkey, topup: u8) -> (Pubkey, Result<u64, String>) {
        let dest = self.token(junior_owner, 0);
        let payer = self.env.payer.pubkey();
        let metas = vec![
            AccountMeta::new(payer, true),
            AccountMeta::new(self.env.market, false),
            AccountMeta::new_readonly(self.registry, false),
            AccountMeta::new(self.state_pda, false),
            AccountMeta::new(self.lp, false),
            AccountMeta::new(self.ledger0, false),
            AccountMeta::new_readonly(self.ledger1, false),
            AccountMeta::new(dest, false),
            AccountMeta::new(self.env.vault, false),
            AccountMeta::new_readonly(self.env.vault_authority, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
        ];
        let r = self.send_raw(raw(101, &[topup]), metas, &[]);
        (dest, r)
    }

    /// Resolved tag 78 (bound tail = vault_lp_state). Valid on a terminal-flat Resolved bound
    /// market (P3 F-14 head): harvests pending LP fees + claim-free residual into the pot.
    fn crank_fees_78(&mut self) -> Result<u64, String> {
        let payer = self.env.payer.pubkey();
        let metas = vec![
            AccountMeta::new(payer, true),
            AccountMeta::new(self.env.market, false),
            AccountMeta::new(self.registry, false),
            AccountMeta::new(self.ledger0, false),
            AccountMeta::new(self.ledger1, false),
            AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            AccountMeta::new(self.state_pda, false),
        ];
        self.send(ProgInstruction::LpVaultCrankFees { domain: 0 }, metas, &[])
    }

    /// Permissionless Resolved tag 8 by a stranger: [closer, market, portfolio, owner(=rent)].
    fn close_portfolio_permissionless(&mut self, p: Pubkey, owner: Pubkey) -> Result<u64, String> {
        let closer = Keypair::new();
        self.env.ensure_signer_account(closer.pubkey());
        let (pid, seq, ep) = self.env.portfolio_identity(p);
        let m = self.env.market;
        self.send(
            ProgInstruction::ClosePortfolio { portfolio_id: pid, expected_sequence: seq, position_epoch: ep },
            vec![AccountMeta::new(closer.pubkey(), true), AccountMeta::new(m, false), AccountMeta::new(p, false), AccountMeta::new(owner, false)],
            &[&closer],
        )
    }

    /// Junior's terminal payout: Resolved tag 102 for `physical − C` (junior owner signs; tail
    /// [7] dest, [8] vault, [9] vault authority, [10] token program). Largest accepted amount
    /// first, halving; returns the total SPL paid to the junior.
    fn junior_release_resolved(&mut self, junior: &Keypair) -> u128 {
        let mut paid = 0u128;
        let mut amt = self.tok(&self.env.vault) as u128;
        while amt > 0 {
            let dest = self.token(junior.pubkey(), 0);
            let mut b = amt.to_le_bytes().to_vec();
            b.extend_from_slice(&0u16.to_le_bytes());
            let metas = vec![
                AccountMeta::new(junior.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new_readonly(self.registry, false),
                AccountMeta::new(self.state_pda, false),
                AccountMeta::new(self.lp, false),
                AccountMeta::new(self.ledger0, false),
                AccountMeta::new(self.ledger1, false),
                AccountMeta::new(dest, false),
                AccountMeta::new(self.env.vault, false),
                AccountMeta::new_readonly(self.env.vault_authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ];
            if self.send_raw(raw(102, &b), metas, &[junior]).is_ok() {
                paid += self.tok(&dest) as u128;
                amt = self.tok(&self.env.vault) as u128;
                continue;
            }
            amt /= 2;
        }
        paid
    }

    /// Keeper terminal sequence after 101 + trader CloseResolved (P3 doc §128): permissionless
    /// tag 8 of each empty trader (rent to owner) and of the vault LP ([3] = registry), then
    /// Resolved tag 78. Returns the 78 result.
    fn terminal_cleanup(&mut self, traders: &[(Pubkey, Pubkey)]) -> Result<u64, String> {
        for &(tp, owner) in traders {
            let r = self.close_portfolio_permissionless(tp, owner);
            eprintln!("   tag8 trader (permissionless) -> {:?}", r.as_ref().map_err(|e| code(e)));
        }
        let (lp, reg) = (self.lp, self.registry);
        let r = self.close_portfolio_permissionless(lp, reg);
        eprintln!("   tag8 vault LP (permissionless, [3]=registry) -> {:?}", r.as_ref().map_err(|e| code(e)));
        let r78 = self.crank_fees_78();
        eprintln!("   resolved tag78 -> {:?}", r78.as_ref().map_err(|e| code(e)));
        r78
    }

    fn crank(&mut self, p: Pubkey) -> Result<u64, String> {
        let slot = self.slot();
        let payer = self.env.payer.pubkey();
        let m = self.env.market;
        self.send(
            ProgInstruction::PermissionlessCrank { now_slot: slot, observations: vec![CrankObservationHint { asset_index: 0, oracle_accounts: 0 }] },
            vec![AccountMeta::new(payer, true), AccountMeta::new(m, false), AccountMeta::new(p, false)],
            &[],
        )
    }

    fn trader(&mut self, capital: u64) -> (Keypair, Pubkey) {
        let k = Keypair::new();
        let p = self.env.create_portfolio(&k);
        let src = self.token(k.pubkey(), capital);
        let (pid, seq, _) = self.env.portfolio_identity(p);
        let (m, v) = (self.env.market, self.env.vault);
        self.send(
            ProgInstruction::Deposit { portfolio_id: pid, expected_sequence: seq, amount: capital as u128 },
            vec![
                AccountMeta::new(k.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(p, false),
                AccountMeta::new(src, false),
                AccountMeta::new(v, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[&k],
        )
        .expect("trader deposit");
        (k, p)
    }

    fn trade_vs_lp(&mut self, taker: &Keypair, tp: Pubkey, size_q: i128) -> Result<u64, String> {
        let (aid, _, aep) = self.env.portfolio_identity(tp);
        let (bid, bseq, bep) = self.env.portfolio_identity(self.lp);
        let (m, lp, mp, ctx, del) = (self.env.market, self.lp, self.matcher, self.ctx, self.delegate);
        self.send(
            ProgInstruction::TradeCpi {
                account_a_portfolio_id: aid,
                account_a_position_epoch: aep,
                account_b_portfolio_id: bid,
                account_b_position_epoch: bep,
                market_id: 1,
                account_b_matcher_sequence: bseq,
                asset_index: 0,
                size_q,
                fee_bps: 0,
                limit_price: 0,
                backing_fee_cap_bps: 10_000,
            },
            vec![
                AccountMeta::new(taker.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(tp, false),
                AccountMeta::new(lp, false),
                AccountMeta::new_readonly(mp, false),
                AccountMeta::new(ctx, false),
                AccountMeta::new_readonly(del, false),
            ],
            &[taker],
        )
    }

    /// Same, with the taker's signed fee consent (>= the market base fee).
    fn trade_vs_lp_fee(&mut self, taker: &Keypair, tp: Pubkey, size_q: i128, fee_bps: u64) -> Result<u64, String> {
        let (aid, _, aep) = self.env.portfolio_identity(tp);
        let (bid, bseq, bep) = self.env.portfolio_identity(self.lp);
        let (m, lp, mp, ctx, del) = (self.env.market, self.lp, self.matcher, self.ctx, self.delegate);
        self.send(
            ProgInstruction::TradeCpi {
                account_a_portfolio_id: aid,
                account_a_position_epoch: aep,
                account_b_portfolio_id: bid,
                account_b_position_epoch: bep,
                market_id: 1,
                account_b_matcher_sequence: bseq,
                asset_index: 0,
                size_q,
                fee_bps,
                limit_price: 0,
                backing_fee_cap_bps: 10_000,
            },
            vec![
                AccountMeta::new(taker.pubkey(), true),
                AccountMeta::new(m, false),
                AccountMeta::new(tp, false),
                AccountMeta::new(lp, false),
                AccountMeta::new_readonly(mp, false),
                AccountMeta::new(ctx, false),
                AccountMeta::new_readonly(del, false),
            ],
            &[taker],
        )
    }

    fn push(&mut self, mark: u64) {
        let s = self.slot() + 1;
        self.env.svm.warp_to_slot(s);
        self.env.push_auth_mark_for_asset_as_admin(0, s, mark);
    }

    fn held(&self) -> u128 {
        self.tokens.iter().map(|k| self.env.svm.get_account(k).map(|a| {
            use solana_sdk::program_pack::Pack;
            spl_token::state::Account::unpack(&a.data).map(|t| t.amount as u128).unwrap_or(0)
        }).unwrap_or(0)).sum()
    }

    /// Full bind per §0.3 order: 74 → 75 seniors → 94 → 99 → 95 → 96 junior.
    fn bound(seniors: &[(&Keypair, u64)], junior: u64, floor_bps: u16) -> (Self, Vec<Pubkey>) {
        let mut w = P3::new();
        w.create_vault();
        let mut atas = Vec::new();
        for (k, amt) in seniors {
            atas.push(w.earn_deposit(k, *amt, false).expect("75 senior deposit (unbound)"));
        }
        let admin = w.env.admin.insecure_clone();
        w.init_vault_lp(&admin, floor_bps).unwrap_or_else(|e| panic!("94 InitVaultLp by marketauth: {e}"));
        let up = w.upgrade.insecure_clone();
        w.set_risk(&up, 0).unwrap_or_else(|e| panic!("99 SetVaultLpRisk by upgrade authority: {e}"));
        if std::env::var("P3_LEGACY_BIND").map_or(false, |v| v == "1") { w.set_matcher(&up).unwrap_or_else(|e| panic!("95 VaultLpSetMatcher by upgrade authority: {e}")); }
        if junior > 0 {
            w.junior_deposit(&admin, junior).unwrap_or_else(|e| panic!("96 junior deposit: {e}"));
        }
        (w, atas)
    }
}

fn code(e: &str) -> Option<u32> {
    custom_code(e)
}

thread_local! { static TL_IM: std::cell::Cell<u64> = std::cell::Cell::new(10_000); }
thread_local! { static TL_LIQ_BPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) }; }
fn market_params() -> V16CuMarketParams {
    let im = TL_IM.with(|c| c.get());
    if im >= 10_000 {
        V16CuMarketParams { initial_price: PRICE, ..V16CuMarketParams::default() }
    } else {
        V16CuMarketParams {
            h_max: 50,
            initial_price: PRICE,
            min_nonzero_mm_req: 599,
            min_nonzero_im_req: 600,
            maintenance_margin_bps: im / 2,
            initial_margin_bps: im,
            liquidation_fee_bps: TL_LIQ_BPS.with(|c| c.get()),
            liquidation_fee_cap: percolator::MAX_PROTOCOL_FEE_ABS,
            max_price_move_bps_per_slot: 20,
            max_accrual_dt_slots: 20,
            max_abs_funding_e9_per_slot: 1_000,
            min_funding_lifetime_slots: 10_000_000,
            ..V16CuMarketParams::default()
        }
    }
}
// (Anvil, copy only) C-7 note: this copy of the P3 harness once seeded a small public B chunk
// (50_000 atoms) for the C-7 wind-down fixtures; upstream 083a0d08 made the chunk the engine
// constant `PUBLIC_B_CHUNK_ATOMS` (1e16 atoms) and the seed (and its thread-locals) is gone. No test
// in this file reaches the immediate-Recovery path through a chunk; that path is pinned at chunk
// scale in `earn_drain_replay` (wedge_residual_above_chunk_*).

impl P3 {
    /// 75 into an explicit domain (0 or 1).
    fn earn_deposit_domain(&mut self, who: &Keypair, amount: u64, bound: bool, domain: u16) -> Result<Pubkey, String> {
        self.env.ensure_signer_account(who.pubkey());
        let ata = self.lp_share_ata(who.pubkey());
        let src = self.token(who.pubkey(), amount);
        // [7] is always the registry domain's ledger (0), [10] the sibling (1); `domain` routes.
        let (own, sib) = (self.ledger0, self.ledger1);
        let mut metas = vec![
            AccountMeta::new(who.pubkey(), true),
            AccountMeta::new(self.env.market, false),
            AccountMeta::new(self.registry, false),
            AccountMeta::new(self.lp_mint, false),
            AccountMeta::new(ata, false),
            AccountMeta::new(src, false),
            AccountMeta::new(self.env.vault, false),
            AccountMeta::new(own, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            AccountMeta::new(sib, false),
        ];
        if bound {
            metas.push(AccountMeta::new(self.state_pda, false));
            metas.push(AccountMeta::new(self.lp, false));
        }
        self.send(ProgInstruction::DepositToLpVault { amount: amount as u128, domain }, metas, &[who]).map(|_| ata)
    }

    fn ledger(&self, d: u16) -> Option<state::BackingDomainLedgerAccountV16> {
        let k = if d == 0 { self.ledger0 } else { self.ledger1 };
        self.env.svm.get_account(&k).and_then(|a| state::read_backing_domain_ledger(&a.data).ok())
    }

    /// Per-domain (principal, loss, recovery, unavailable) and physical fresh backing.
    fn domains(&self) -> [(u128, u128, u128, u128, u128); 2] {
        let (_, g) = self.env.market_state();
        let mut out = [(0, 0, 0, 0, 0); 2];
        for d in 0..2u16 {
            let l = self.ledger(d);
            let phys = g.source_backing_buckets[d as usize].fresh_unliened_backing_num / percolator::BOUND_SCALE;
            out[d as usize] = match l {
                Some(l) => (l.total_principal_atoms, l.cumulative_loss_atoms, l.cumulative_recovery_atoms, l.last_observed_unavailable_principal_atoms, phys),
                None => (0, 0, 0, 0, phys),
            };
        }
        out
    }

    /// Floored-per-domain NAV (the security finding's formula) and the true cover
    /// min(floored NAV, physical). Impairment_d = unavailable_d (booked loss not yet recovered).
    fn cover(&self) -> (u128, u128, u128) {
        let d = self.domains();
        let floored: u128 = d.iter().map(|x| x.0.saturating_sub(x.3)).sum();
        let physical: u128 = d.iter().map(|x| x.4).sum();
        (floored, physical, floored.min(physical))
    }

    fn pos(&self, p: Pubkey) -> i128 {
        self.env.portfolio_state(p).legs.iter().find(|l| l.active && l.asset_index == 0).map(|l| l.basis_pos_q).unwrap_or(0)
    }

    fn catch_up(&mut self, ports: &[Pubkey], rounds: usize) {
        let mark = MARK.with(|c| c.get());
        for _ in 0..rounds {
            let s = self.slot() + 20;
            self.env.svm.warp_to_slot(s);
            if self.env.market_state().1.mode == percolator::MarketModeV16::Live {
                self.env.push_auth_mark_for_asset_as_admin(0, s, mark);
            }
            for p in ports {
                let _ = self.crank(*p);
            }
        }
    }

    fn registry_shares(&self) -> u128 {
        self.env.svm.get_account(&self.registry).and_then(|a| state::read_lp_vault_registry(&a.data).ok()).map_or(0, |r| r.total_lp_shares_outstanding)
    }
}

const U: i128 = POS_SCALE as i128;
thread_local! { static MARK: std::cell::Cell<u64> = std::cell::Cell::new(PRICE); }

/// Builds the Q1 cross-domain state with REAL flows: seniors in BOTH domains (tag 75 domain
/// field), a small junior, then a trader win against the vault LP large enough to exceed the
/// junior so the loss is realised against a backing pot. Returns the world + senior ATAs.
fn q1_world(d0: u64, d1: u64, junior: u64, up_pushes: usize) -> (P3, Vec<(Keypair, Pubkey)>, (Keypair, Pubkey)) {
    let mut w = P3::new();
    w.create_vault();
    let s0 = Keypair::new();
    let s1 = Keypair::new();
    let a0 = w.earn_deposit_domain(&s0, d0, false, 0).expect("75 senior domain 0");
    let a1 = w.earn_deposit_domain(&s1, d1, false, 1).expect("75 senior domain 1");
    let admin = w.env.admin.insecure_clone();
    w.init_vault_lp(&admin, 1_000).unwrap_or_else(|e| panic!("94: {e}"));
    let up = w.upgrade.insecure_clone();
    w.set_risk(&up, 0).unwrap_or_else(|e| panic!("99: {e}"));
    w.junior_deposit(&admin, junior).unwrap_or_else(|e| panic!("96: {e}"));
    let (t, tp) = w.trader(50_000_000);
    let r = w.trade_vs_lp(&t, tp, 3 * U);
    eprintln!("Q1 open long 3 vs vault LP -> {:?} pos {}", r.as_ref().map_err(|e| code(e)), w.pos(tp));
    let lp = w.lp;
    MARK.with(|c| c.set(PRICE));
    for _ in 0..up_pushes {
        let m = MARK.with(|c| c.get()) * 124 / 100;
        MARK.with(|c| c.set(m));
        w.push(m);
        w.catch_up(&[tp, lp], 30);
        let g = w.env.market_state().1;
        let t_ = w.env.portfolio_state(tp);
        eprintln!("   push -> eff {} tgt {} | trader pos {} cap {} pnl {} | lp pos {}", g.assets[0].effective_price, g.assets[0].raw_oracle_target_price, w.pos(tp), t_.capital, t_.pnl, w.pos(lp));
    }
    // trader realises: close (retry while lagged)
    for _ in 0..8 {
        let r = w.trade_vs_lp(&t, tp, -w.pos(tp));
        eprintln!("   close -> {:?}", r.as_ref().map_err(|e| code(e)));
        if r.is_ok() { break; }
        w.catch_up(&[tp, lp], 5);
    }
    w.catch_up(&[tp, lp], 5);
    // The winner realises its PnL (ConvertReleasedPnl, owner-signed) so the LP's loss is paid
    // out of backing; the LP's negative PnL is settled by cranks.
    for _ in 0..6 {
        let tpnl = w.env.portfolio_state(tp).pnl;
        if tpnl > 0 {
            let (pid, _, pep) = w.env.portfolio_identity(tp);
            let m = w.env.market;
            let r = w.send(ProgInstruction::ConvertReleasedPnl { portfolio_id: pid, position_epoch: pep, amount: tpnl as u128 },
                vec![AccountMeta::new(t.pubkey(), true), AccountMeta::new(m, false), AccountMeta::new(tp, false)], &[&t]);
            eprintln!("   trader convert {tpnl} -> {:?}", r.as_ref().map_err(|e| code(e)));
        }
        w.catch_up(&[tp, lp], std::env::var("Q1_WAIT").ok().and_then(|v| v.parse().ok()).unwrap_or(10));
        let s_ = w.slot() + 1;
        w.env.svm.warp_to_slot(s_);
        let rl = w.crank(lp);
        let rt = w.crank(tp);
        eprintln!("   crank lp -> {:?} trader -> {:?}", rl.as_ref().map_err(|e| code(e)), rt.as_ref().map_err(|e| code(e)));
    }
    let t_ = w.env.portfolio_state(tp);
    let g = w.env.market_state().1;
    let sc: Vec<_> = g.source_credit.iter().take(2).map(|c| (c.credit_rate_num, c.positive_claim_bound_num / percolator::BOUND_SCALE, c.fresh_reserved_backing_num / percolator::BOUND_SCALE, c.spent_backing_num / percolator::BOUND_SCALE)).collect();
    eprintln!("   trader after: cap {} pnl {} reserved {} | hlock {} stress {} loss_stale {} b_stale {} neg {} | sc {:?} | buckets {:?} | a {}/{}", t_.capital, t_.pnl, t_.reserved_pnl, g.bankruptcy_hlock_active, g.threshold_stress_active, g.loss_stale_active, g.b_stale_account_count, g.negative_pnl_account_count, sc,
        g.source_backing_buckets.iter().take(2).map(|b| (b.status, b.fresh_unliened_backing_num / percolator::BOUND_SCALE, b.valid_liened_backing_num / percolator::BOUND_SCALE)).collect::<Vec<_>>(), g.assets[0].a_long, g.assets[0].a_short);
    (w, vec![(s0, a0), (s1, a1)], (t, tp))
}

fn q1_report(w: &P3, label: &str) {
    let d = w.domains();
    let (floored, physical, cover) = w.cover();
    let lp = w.env.svm.get_account(&w.lp).and_then(|a| state::read_portfolio(&a.data).ok()).map(|p| (p.capital, p.pnl, p.legs.iter().filter(|l| l.active).count()));
    eprintln!("Q1[{label}] C {} | d0 (principal, loss, recov, unavail, phys) {:?} | d1 {:?} | floored NAV {floored} physical {physical} cover {cover} | LP {:?} | vault tok {}",
        w.c(), d[0], d[1], lp, w.tok(&w.env.vault));
}

/// Probe: print the cross-domain state reached by real flows (no assertion beyond vacuity).
#[allow(dead_code)]
fn q1_probe_cross_domain_state() {
    for (d0, d1, j, n) in [(9_000_000u64, 1_000_000u64, 1_000_000u64, 6usize), (1_000_000, 9_000_000, 1_000_000, 6)] {
        let (w, _, _) = q1_world(d0, d1, j, n);
        q1_report(&w, &format!("d0 {d0} d1 {d1} junior {j} pushes {n}"));
    }
}

// ─────────────────────────────── F14-Q1 (injected) ───────────────────────────────
// No real flow reached "one domain's net impairment > its principal while the other is
// positive" within the 1× vault-LP cap (a +264% move bankrupts the LP but the market h-locks
// before the winner's claim consumes backing; see q1_probe). So the state is INJECTED,
// consistently across the engine header (bucket fresh backing, header fresh total, per-domain
// fresh reservation, c_tot) and BOTH domain ledgers:
//   seniors: 9,000,000 routed to domain 0, 1,000,000 to domain 1 (C = 10,000,000); junior 1,000,000.
//   A 3,000,000 loss is booked to domain 1's ledger (net impairment 3M > principal 1M), while
//   physically it drained domain 1's pot (1M) AND 2M of domain 0's pot (cross-domain). Domain 0's
//   ledger observed the 2M as unavailable principal but booked no loss. The 3M went to a winning
//   trader's capital (c_tot += 3M; vault tokens unchanged).
//   floored NAV = (9M − 0) + max(0, 1M − 3M) = 9,000,000; physical = 7M + 0 = 7,000,000.
//   cover = min(floored, physical) = 7,000,000.

const BS: u128 = percolator::BOUND_SCALE;

impl P3 {
    fn write_ledger(&mut self, d: u16, f: impl FnOnce(&mut state::BackingDomainLedgerAccountV16)) {
        let k = if d == 0 { self.ledger0 } else { self.ledger1 };
        let mut a = self.env.svm.get_account(&k).expect("ledger exists");
        let mut l = state::read_backing_domain_ledger(&a.data).expect("ledger");
        f(&mut l);
        let hl = percolator_prog::constants::HEADER_LEN;
        let n = core::mem::size_of::<state::BackingDomainLedgerAccountV16>();
        a.data[hl..hl + n].copy_from_slice(bytemuck::bytes_of(&l));
        self.env.svm.set_account(k, a).unwrap();
    }

    fn q1_inject(&mut self, winner: Pubkey) {
        let l0 = self.ledger(0).expect("ledger0");
        let l1 = self.ledger(1).expect("ledger1");
        assert_eq!((l0.total_principal_atoms, l1.total_principal_atoms), (9_000_000, 1_000_000), "vacuity: senior principal per domain");
        // engine header: pots 9M/1M -> 7M/0M, header fresh total -3M, per-domain reservation.
        let mut acct = self.env.svm.get_account(&self.env.market).unwrap();
        let (cfg, mut g) = state::read_market(&acct.data).unwrap();
        let f0 = g.source_backing_buckets[0].fresh_unliened_backing_num;
        let f1 = g.source_backing_buckets[1].fresh_unliened_backing_num;
        assert_eq!((f0 / BS, f1 / BS), (9_000_000, 1_000_000), "vacuity: pots before injection");
        eprintln!("Q1 pre-inject: fresh_total {} sc0 {:?} sc1 {:?} b0 {:?} b1 {:?} c_tot {} vault {}", g.source_fresh_backing_total_num / BS,
            (g.source_credit[0].fresh_reserved_backing_num / BS, g.source_credit[0].spent_backing_num / BS, g.source_credit[0].provider_receivable_num / BS),
            (g.source_credit[1].fresh_reserved_backing_num / BS, g.source_credit[1].spent_backing_num / BS, g.source_credit[1].provider_receivable_num / BS),
            (g.source_backing_buckets[0].status, g.source_backing_buckets[0].valid_liened_backing_num / BS, g.source_backing_buckets[0].consumed_liened_backing_num / BS),
            (g.source_backing_buckets[1].status, g.source_backing_buckets[1].valid_liened_backing_num / BS, g.source_backing_buckets[1].consumed_liened_backing_num / BS), g.c_tot, g.vault);
        // Loss realised as CONSUMED liened backing on domain 1 (3M, the engine's unavailable-
        // principal measure = consumed + impaired liened), while physically 1M came out of domain
        // 1's pot and 2M out of domain 0's pot (cross-domain draw). Domain 0's bucket shows no
        // consumed lien, so its ledger books no loss.
        g.source_backing_buckets[0].fresh_unliened_backing_num = f0 - 2_000_000 * BS;
        g.source_backing_buckets[1].fresh_unliened_backing_num = f1 - 999_999 * BS; // 1 atom left (Fresh bucket)
        g.source_backing_buckets[1].consumed_liened_backing_num += 3_000_000 * BS;
        g.source_fresh_backing_total_num -= 2_999_999 * BS;
        g.source_credit[0].fresh_reserved_backing_num -= 2_000_000 * BS;
        g.source_credit[1].fresh_reserved_backing_num -= 999_999 * BS;
        g.source_credit[1].spent_backing_num += 3_000_000 * BS;
        g.c_tot += 2_999_999;
        let mut pa = self.env.svm.get_account(&winner).unwrap();
        let mut p = state::read_portfolio(&pa.data).unwrap();
        p.capital += 2_999_999;
        state::write_portfolio(&mut pa.data, &p).unwrap();
        state::write_market(&mut acct.data, &cfg, &g).unwrap();
        self.env.svm.set_account(self.env.market, acct).unwrap();
        self.env.svm.set_account(winner, pa).unwrap();
        // ledgers: d1 books the whole 3M loss (> its 1M principal); d0 observed 2M unavailable, no loss.
        // sync-consistent: d1 observed unavailable 3M and booked it as loss; d0 observed nothing.
        self.write_ledger(1, |l| { l.cumulative_loss_atoms += 3_000_000; l.last_observed_unavailable_principal_atoms = 3_000_000; });
    }

    /// Floored NAV exactly as the finding states (impairment = loss − recovery, floored per domain).
    fn q1_nav(&self) -> (u128, u128, u128) {
        let mut floored = 0u128;
        for d in 0..2u16 {
            let l = self.ledger(d).unwrap();
            let imp = l.cumulative_loss_atoms.saturating_sub(l.cumulative_recovery_atoms);
            floored += l.total_principal_atoms.saturating_sub(imp);
        }
        let (_, g) = self.env.market_state();
        let physical: u128 = (0..2).map(|d| g.source_backing_buckets[d].fresh_unliened_backing_num / BS).sum();
        (floored, physical, floored.min(physical))
    }

    fn execute_redeem_domain(&mut self, who: &Keypair, domain: u16) -> (Pubkey, Result<u64, String>) {
        let red = state::derive_lp_redemption(&self.env.program_id, &self.registry, &who.pubkey()).0;
        let dest = self.token(who.pubkey(), 0);
        let payer = self.env.payer.pubkey();
        let metas = vec![
            AccountMeta::new(payer, true),
            AccountMeta::new(self.env.market, false),
            AccountMeta::new(self.registry, false),
            AccountMeta::new(red, false),
            AccountMeta::new(self.lp_mint, false),
            AccountMeta::new(self.escrow, false),
            AccountMeta::new(self.env.vault, false),
            AccountMeta::new_readonly(self.env.vault_authority, false),
            AccountMeta::new(self.ledger0, false),
            AccountMeta::new(dest, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(self.ledger1, false),
            AccountMeta::new(who.pubkey(), false),
            AccountMeta::new(self.state_pda, false),
            AccountMeta::new(self.lp, false),
        ];
        bound_cooldown_wait(&mut self.env.svm);
        let r = self.send(ProgInstruction::ExecuteRedemption { domain }, metas, &[]);
        (dest, r)
    }

    fn live_release_102(&mut self, junior: &Keypair, amount: u128) -> Result<u64, String> {
        let mut b = amount.to_le_bytes().to_vec();
        b.extend_from_slice(&0u16.to_le_bytes());
        let metas = vec![
            AccountMeta::new(junior.pubkey(), true),
            AccountMeta::new(self.env.market, false),
            AccountMeta::new_readonly(self.registry, false),
            AccountMeta::new(self.state_pda, false),
            AccountMeta::new(self.lp, false),
            AccountMeta::new(self.ledger0, false),
            AccountMeta::new(self.ledger1, false),
        ];
        self.send_raw(raw(102, &b), metas, &[junior])
    }
}

/// Bound world with seniors 9M (domain 0) + 1M (domain 1), junior 1M, and a trader portfolio
/// that receives the injected win. Returns (world, [(s0, ata0), (s1, ata1)], winner).
fn q1_injected_world() -> (P3, Vec<(Keypair, Pubkey)>, Pubkey) {
    let mut w = P3::new();
    w.create_vault();
    let s0 = Keypair::new();
    let s1 = Keypair::new();
    let a0 = w.earn_deposit_domain(&s0, 9_000_000, false, 0).expect("75 senior d0");
    let a1 = w.earn_deposit_domain(&s1, 1_000_000, false, 1).expect("75 senior d1");
    let admin = w.env.admin.insecure_clone();
    w.init_vault_lp(&admin, 1_000).unwrap_or_else(|e| panic!("94: {e}"));
    let up = w.upgrade.insecure_clone();
    w.set_risk(&up, 0).unwrap_or_else(|e| panic!("99: {e}"));
    w.junior_deposit(&admin, 1_000_000).unwrap_or_else(|e| panic!("96: {e}"));
    let (_t, tp) = w.trader(1_000_000);
    assert_eq!(w.c(), 10_000_000, "vacuity: C seeded to combined NAV");
    if std::env::var("Q1_NO_INJECT").is_err() {
        w.q1_inject(tp);
    }
    let (floored, physical, cover) = w.q1_nav();
    eprintln!("Q1 injected: floored NAV {floored} physical {physical} cover {cover} C {}", w.c());
    assert!(std::env::var("Q1_NO_INJECT").is_ok() || floored > physical, "vacuity: the injected state must overstate (floored {floored} > physical {physical})");
    (w, vec![(s0, a0), (s1, a1)], tp)
}

fn q1_prep(w: &mut P3) {
    let s = w.slot() + 1;
    w.env.svm.warp_to_slot(s);
    w.env.push_auth_mark_for_asset_as_admin(0, s, PRICE);
    let lp = w.lp;
    let _ = w.crank(lp);
    let _ = w.crank_fees_78();
}

/// 77: seniors are paid pro rata to cover = min(floored NAV, physical); the FIRST redeemer must
/// not be paid out of phantom (floored-only) NAV and the LAST must not be shorted.
/// IGNORED: the injected cross-domain state is not yet fully engine-consistent (75 and Live 102
/// refuse with 40, 77 aborts ProgramFailedToComplete on 31efd250), so a pass/fail here does
/// not yet speak to F14-Q1. Needs a builder-supplied real flow or a consistent injector.
#[allow(dead_code)]
fn q1_injected_77_senior_redeem_pays_at_cover_not_floored_nav() {
    let (mut w, seniors, _) = q1_injected_world();
    let (floored, physical, cover) = w.q1_nav();
    let c = w.c();
    let s_total = w.registry_shares();
    let per = cover.min(c);
    let mut paid = Vec::new();
    for (i, (who, ata)) in seniors.iter().enumerate() {
        let who = who.insecure_clone();
        let shares = w.tok(ata) as u128;
        q1_prep(&mut w);
        w.request_redeem(&who, *ata, shares).expect("76 request");
        q1_prep(&mut w);
        let dom = i as u16;
        let (dest, r) = w.execute_redeem_domain(&who, dom);
        let (dest, r) = if r.is_err() { w.execute_redeem_domain(&who, 1 - dom) } else { (dest, r) };
        let got = w.tok(&dest) as u128;
        if let Err(e) = &r { eprintln!("   77 err: {}", e.split("err: ").nth(1).unwrap_or("").chars().take(120).collect::<String>()); }
        let fair = shares * per / s_total;
        eprintln!("Q1-77 senior {i}: shares {shares}/{s_total} -> {:?} paid {got}; fair at cover {fair}; at floored NAV {}", r.as_ref().map_err(|e| code(e)), shares * floored.min(c) / s_total);
        paid.push((got, fair, r.is_ok()));
    }
    let (g0, f0, _) = paid[0];
    assert!(g0 <= f0 + 2, "Q1: first senior paid {g0} > its share of cover {f0} (paid from phantom floored NAV; floored {floored} physical {physical})");
    let (g1, f1, ok1) = paid[1];
    assert!(ok1 && g1 + 2 >= f1, "Q1: later senior shorted: paid {g1} (ok={ok1}) < fair share of cover {f1}");
}

/// 75: a new depositor must be priced at cover, not the overstated floored NAV (no over-payment).
/// IGNORED: the injected cross-domain state is not yet fully engine-consistent (75 and Live 102
/// refuse with 40, 77 aborts ProgramFailedToComplete on 31efd250), so a pass/fail here does
/// not yet speak to F14-Q1. Needs a builder-supplied real flow or a consistent injector.
#[allow(dead_code)]
fn q1_injected_75_deposit_is_priced_at_cover_or_refused() {
    let (mut w, _, _) = q1_injected_world();
    let (floored, physical, cover) = w.q1_nav();
    let c = w.c();
    let s_total = w.registry_shares();
    let who = Keypair::new();
    q1_prep(&mut w);
    let r = w.earn_deposit_domain(&who, 1_000_000, true, 0);
    match r {
        Err(e) => eprintln!("Q1-75 deposit refused -> {:?} (acceptable)", code(&e)),
        Ok(ata) => {
            let minted = w.tok(&ata) as u128;
            let fair = 1_000_000u128 * s_total / cover.min(c);
            let at_floored = 1_000_000u128 * s_total / floored.min(c);
            eprintln!("Q1-75 deposit 1,000,000 minted {minted}; fair at cover {fair}; at floored NAV {at_floored} (floored {floored} physical {physical})");
            assert!(minted + 2 >= fair, "Q1: depositor priced at the overstated NAV: minted {minted} < fair {fair} (value transferred to existing seniors)");
        }
    }
}

/// 97 and Live 102: the junior can take at most (cover − C)+ (= 0 here) while seniors are impaired.
#[allow(dead_code)]
fn q1_injected_97_and_live_102_bounded_by_cover_minus_c() {
    let (mut w, _, _) = q1_injected_world();
    let (_, _, cover) = w.q1_nav();
    let bound = cover.saturating_sub(w.c());
    let admin = w.env.admin.insecure_clone();
    q1_prep(&mut w);
    let vault0 = w.tok(&w.env.vault) as u128;
    for amt in [1u128, 100_000, 500_000, 1_000_000] {
        let (dest, r) = w.junior_withdraw(&admin, admin.pubkey(), amt);
        let got = w.tok(&dest) as u128;
        eprintln!("Q1-97 junior withdraw {amt} -> {:?} got {got} (bound {bound})", r.as_ref().map_err(|e| code(e)));
        assert!(got <= bound, "Q1: junior withdrew {got} > (cover − C)+ = {bound}");
    }
    let lpcap0 = w.env.portfolio_state(w.lp).capital;
    for amt in [1u128, 100_000, 1_000_000] {
        let r = w.live_release_102(&admin, amt);
        eprintln!("Q1-102 live release {amt} -> {:?}", r.as_ref().map_err(|e| code(e)));
        if r.is_ok() {
            assert!(amt <= bound, "Q1: Live 102 released {amt} of backing > (cover − C)+ = {bound}");
        }
    }
    let _ = lpcap0;
    assert_eq!(w.tok(&w.env.vault) as u128, vault0, "no SPL left the vault via 97/102");
}

// ─────────────────────────────── F14-Q2 ───────────────────────────────

fn market_with_capacity(cap: u16) -> P3 {
    CAP.with(|c| c.set(cap));
    let w = P3::new();
    CAP.with(|c| c.set(1));
    w
}
thread_local! { static CAP: std::cell::Cell<u16> = std::cell::Cell::new(1); }

/// Positive control: a single-asset market binds.
#[allow(dead_code)]
fn q2_control_single_asset_market_binds() {
    let mut w = P3::new();
    w.create_vault();
    let s = Keypair::new();
    w.earn_deposit_domain(&s, 1_000_000, false, 0).expect("75");
    let admin = w.env.admin.insecure_clone();
    w.init_vault_lp(&admin, 1_000).expect("94 binds on a single-asset market");
}

/// 94 must refuse on a multi-asset market (capacity 2), with no state change.
#[allow(dead_code)]
fn q2_tag94_refuses_bind_on_multi_asset_market() {
    let mut w = market_with_capacity(2);
    w.create_vault();
    let s = Keypair::new();
    w.earn_deposit_domain(&s, 1_000_000, false, 0).expect("75");
    let admin = w.env.admin.insecure_clone();
    let st0 = w.env.svm.get_account(&w.state_pda).map(|a| a.data);
    let m0 = w.env.svm.get_account(&w.env.market).unwrap().data;
    let r = w.init_vault_lp(&admin, 1_000);
    eprintln!("Q2 94 on capacity-2 market -> {:?}", r.as_ref().map_err(|e| code(e)));
    assert!(r.is_err(), "Q2: tag 94 must refuse a vault-LP bind on a multi-asset market");
    assert_eq!(w.env.svm.get_account(&w.state_pda).map(|a| a.data), st0, "no vault_lp_state created");
    assert_eq!(w.env.svm.get_account(&w.env.market).unwrap().data, m0, "market unchanged");
}

/// Enabling a second asset on a market that already has a bound vault must be refused, on every
/// path the wrapper exposes (activate a fresh slot; permissionless append/activation).
#[allow(dead_code)]
fn q2_second_asset_activation_refused_on_bound_market() {
    // Bind on capacity-1, then try to grow the market to a second asset.
    let mut w = P3::new();
    w.create_vault();
    let s = Keypair::new();
    w.earn_deposit_domain(&s, 1_000_000, false, 0).expect("75");
    let admin = w.env.admin.insecure_clone();
    w.init_vault_lp(&admin, 1_000).expect("94 single asset");
    // Path 1: grow the account (capacity 2) and activate slot 1 as marketauth.
    w.env.grow_market_capacity_for_test(2);
    let m0 = w.env.svm.get_account(&w.env.market).unwrap().data;
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let slot = w.slot() + 1;
        w.env.activate_asset(1, slot, PRICE)
    }));
    eprintln!("Q2 activate asset 1 on bound market -> {}", if r.is_ok() { "SUCCEEDED" } else { "refused" });
    assert!(r.is_err(), "Q2: activating a second asset on a market with a bound vault must be refused");
    assert_eq!(w.env.svm.get_account(&w.env.market).unwrap().data, m0, "market unchanged");
    // Path 2: permissionless append/activation (market-init fee policy on, fee paid).
    let r2 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = w.env.update_market_init_fee_policy_with_cu(1);
        let creator = Keypair::new();
        let k = creator.pubkey();
        let slot = w.slot() + 2;
        w.env.activate_permissionless_asset_with_fee(&creator, 1, slot, PRICE, k, k, k, k, 1)
    }));
    eprintln!("Q2 permissionless activation on bound market -> {}", if r2.is_ok() { "SUCCEEDED" } else { "refused" });
    assert!(r2.is_err(), "Q2: permissionless activation of a second asset on a bound market must be refused");
}

// ─────────────── H-lock liveness candidate (coordinator follow-up) ───────────────
// After a vault-LP loss larger than the junior (+264%), the market sat h-locked with
// loss_stale and the winner's conversion returned 21 for >1,200 slots. Try every PERMISSIONLESS
// progress path in escalating phases and record which (if any) clears it within N slots.
#[allow(dead_code)]
fn hlock_after_vault_lp_bankruptcy_permissionless_exits() {
    let (mut w, _seniors, (t, tp)) = q1_world(9_000_000, 1_000_000, 1_000_000, 6);
    let lp = w.lp;
    let m = w.env.market;
    let status = |w: &P3| {
        let g = w.env.market_state().1;
        let tr = w.env.portfolio_state(tp);
        (g.bankruptcy_hlock_active, g.loss_stale_active, g.threshold_stress_active, tr.pnl, tr.capital, g.current_slot)
    };
    let try_convert = |w: &mut P3| -> Option<u32> {
        let pnl = w.env.portfolio_state(tp).pnl;
        if pnl <= 0 { return Some(0); }
        let (pid, _, pep) = w.env.portfolio_identity(tp);
        let r = w.send(ProgInstruction::ConvertReleasedPnl { portfolio_id: pid, position_epoch: pep, amount: pnl as u128 },
            vec![AccountMeta::new(t.pubkey(), true), AccountMeta::new(m, false), AccountMeta::new(tp, false)], &[&t]);
        r.err().map(|e| code(&e).unwrap_or(u32::MAX))
    };
    eprintln!("HLOCK start: (hlock, loss_stale, stress, trader pnl, cap, slot) = {:?}; convert -> {:?}", status(&w), try_convert(&mut w));
    {
        let s = w.slot() + 1;
        w.env.svm.warp_to_slot(s);
        let rl = w.crank(lp);
        let rt = w.crank(tp);
        let lpp = w.env.svm.get_account(&lp).and_then(|a| state::read_portfolio(&a.data).ok());
        let g = w.env.market_state().1;
        eprintln!("HLOCK diag: crank lp -> {:?}, trader -> {:?}; LP {:?}; eff {} tgt {}; a {}/{} oi {}/{} modes {:?}/{:?}; neg {} b_stale {} stale_cert {}",
            rl.as_ref().map_err(|e| code(e)), rt.as_ref().map_err(|e| code(e)),
            lpp.map(|p| (p.capital, p.pnl, p.legs.iter().filter(|l| l.active).map(|l| l.basis_pos_q).collect::<Vec<_>>(), p.stale_state, p.b_stale_state, p.close_progress)),
            g.assets[0].effective_price, g.assets[0].raw_oracle_target_price, g.assets[0].a_long, g.assets[0].a_short, g.assets[0].oi_eff_long_q, g.assets[0].oi_eff_short_q, g.assets[0].mode_long, g.assets[0].mode_short,
            g.negative_pnl_account_count, g.b_stale_account_count, g.stale_certificate_count);
    }
    let mut log = Vec::new();
    let phases: [(&str, u64); 4] = [("A crank burst (trader+LP every slot)", 2_000), ("B + 45 FinalizeResetSide + 89 Expire each slot", 2_000), ("C keeper refresh: push same mark + crank every 20 slots", 20_000), ("D long wait + crank every 500 slots", 200_000)];
    for (name, n) in phases {
        let step = if name.starts_with('C') { 20 } else if name.starts_with('D') { 500 } else { 1 };
        let mut t0 = 0u64;
        let mut cleared_at = None;
        while t0 < n {
            t0 += step;
            let s = w.slot() + step;
            w.env.svm.warp_to_slot(s);
            if (name.starts_with('C') || name.starts_with('D')) && w.env.market_state().1.mode == percolator::MarketModeV16::Live {
                let mk = MARK.with(|c| c.get());
                w.push(mk);
            }
            let _ = w.crank(lp);
            let _ = w.crank(tp);
            if name.starts_with('B') {
                for side in 0..2u8 { let _ = w.send(ProgInstruction::FinalizeResetSide { asset_index: 0, side }, vec![AccountMeta::new(m, false)], &[]); }
                for d in 0..2u16 { let _ = w.send(ProgInstruction::ExpireBackingBucket { domain: d }, vec![AccountMeta::new(m, false)], &[]); }
            }
            let st = status(&w);
            if (!st.0 && !st.1) || w.env.market_state().1.mode == percolator::MarketModeV16::Resolved {
                cleared_at = Some(t0);
                break;
            }
        }
        let conv = try_convert(&mut w);
        let line = format!("phase {name}: cleared {:?} (slots), status {:?}, convert -> {:?}", cleared_at, status(&w), conv);
        eprintln!("HLOCK {line}");
        log.push(line);
        if cleared_at.is_some() && conv.map_or(true, |c| c == 0) {
            break;
        }
    }
    let st = status(&w);
    eprintln!("HLOCK final: {:?}", st);
    if (st.0 || st.1) && w.env.market_state().1.mode != percolator::MarketModeV16::Resolved {
        log.push("privileged probe used".to_string());
        // Privileged escape probe (NOT counted as a permissionless exit): admin ResolveMarket.
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { w.env.resolve(); }));
        let g = w.env.market_state().1;
        eprintln!("HLOCK privileged probe: admin ResolveMarket -> {}; mode {:?} hlock {}", if r.is_ok() { "ok" } else { "FAILED" }, g.mode, g.bankruptcy_hlock_active);
    }
    // Review of the P3 builder's note (credit: Anvil, indep-f14q-anvil-hlock.patch): the engine
    // keeps the h-lock FLAG set in Resolved by design, so the liveness criterion is PROGRESS —
    // either the h-lock clears in Live, or the market reaches Resolved WITHOUT any privileged
    // instruction (the payout side is asserted in hlock_exit_via_recovery_everyone_paid).
    let resolved_permissionlessly = w.env.market_state().1.mode == percolator::MarketModeV16::Resolved && !log.iter().any(|l| l.contains("privileged"));
    assert!((!st.0 && !st.1) || resolved_permissionlessly, "no permissionless progress out of the h-lock: {log:?}");
}

/// H-lock exit on the fixed head (test by the P3 builder, Anvil — indep-f14q-anvil-hlock.patch;
/// reviewed and tightened by Sieve: nothing stranded, seniors paid, token totals conserved).
/// Original note:: the expired bankrupt close of the vault LP
/// escalates to Recovery through the permissionless crank (upstream expired-close valve), the
/// Recovery step reaches Resolved, and then every claim is paid permissionlessly: the winner
/// (resolved close), the seniors (77 at min(physical, C)), the junior (102, nothing left).
#[allow(dead_code)]
fn hlock_exit_via_recovery_everyone_paid() {
    let (mut w, seniors, (t, tp)) = q1_world(9_000_000, 1_000_000, 1_000_000, 6);
    let lp = w.lp;
    let v_tokens0 = w.tok(&w.env.vault) as u128;
    let mut modes = vec![];
    for _ in 0..40 {
        let s = w.slot() + 50;
        w.env.svm.warp_to_slot(s);
        let _ = w.crank(lp);
        let _ = w.crank(tp);
        let m = w.env.market_state().1.mode;
        if modes.last() != Some(&m) { modes.push(m); }
        if m == percolator::MarketModeV16::Resolved { break; }
    }
    eprintln!("ANVIL hlock modes: {modes:?}");
    assert_eq!(w.env.market_state().1.mode, percolator::MarketModeV16::Resolved, "reached Resolved permissionlessly");
    // Winner: permissionless resolved close (pays the owner) — loop, progress-only first.
    let t_cap0 = w.env.portfolio_state(tp).capital;
    let t_pnl0 = w.env.portfolio_state(tp).pnl;
    let mut paid_t = 0u128;
    for _ in 0..6 {
        let jo = w.env.admin.pubkey();
        let (_, r0) = w.settle_resolved(jo, 0);
        let (_, r1) = w.settle_resolved(jo, 1);
        let lpp = w.env.svm.get_account(&lp).and_then(|a| state::read_portfolio(&a.data).ok());
        let ps = w.env.portfolio_state(tp);
        eprintln!("   101 -> {:?}/{:?}; LP {:?}; winner cap {} pnl {} receipt {:?}", r0.as_ref().map_err(|e| code(e)), r1.as_ref().map_err(|e| code(e)),
            lpp.map(|p| (p.capital, p.pnl, p.close_progress.residual_remaining, p.close_progress.active)), ps.capital, ps.pnl, (ps.resolved_payout_receipt.present, ps.resolved_payout_receipt.finalized));
        let dest = w.token(t.pubkey(), 0);
        let payer = w.env.payer.pubkey();
        let m = w.env.market;
        let nft = Pubkey::find_program_address(&[b"nft_registry", m.as_ref()], &w.env.program_id).0;
        let r = w.send(ProgInstruction::CloseResolved { fee_rate_per_slot: 0 }, vec![
            AccountMeta::new_readonly(t.pubkey(), false), AccountMeta::new(m, false), AccountMeta::new(tp, false),
            AccountMeta::new(dest, false), AccountMeta::new(w.env.vault, false), AccountMeta::new_readonly(w.env.vault_authority, false),
            AccountMeta::new_readonly(spl_token::ID, false), AccountMeta::new_readonly(nft, false)], &[]);
        let _ = payer;
        paid_t += w.tok(&dest) as u128;
        eprintln!("   winner CloseResolved -> {:?} paid so far {paid_t}", r.as_ref().map_err(|e| code(e)));
        let ps = w.env.portfolio_state(tp);
        if ps.capital == 0 && ps.pnl == 0 { break; }
        let s = w.slot() + 50;
        w.env.svm.warp_to_slot(s);
    }
    eprintln!("ANVIL hlock: winner cap0 {t_cap0} pnl0 {t_pnl0} paid {paid_t}; hlock {}", w.env.market_state().1.bankruptcy_hlock_active);
    assert!(paid_t >= t_cap0 as u128, "winner gets at least its capital back");
    let r = w.terminal_cleanup(&[(tp, t.pubkey())]);
    eprintln!("ANVIL hlock terminal cleanup 78 -> {:?}", r.as_ref().map_err(|e| code(e)));
    let mut senior_paid = 0u128;
    for (k, ata) in &seniors {
        let shares = w.tok(ata) as u128;
        if shares == 0 { continue; }
        let _ = w.request_redeem(k, *ata, shares);
        let (mut dest, mut r) = w.execute_redeem(k, true);
        if r.is_err() {
            // the redeemer picks the pot the payout is drawn from; try the sibling pot
            let x = w.execute_redeem_domain(k, 1);
            dest = x.0;
            r = x.1;
        }
        eprintln!("   senior 77 -> {:?}", r.as_ref().map_err(|e| code(e)));
        r.expect("every senior exits");
        senior_paid += w.tok(&dest) as u128;
    }
    let jr = w.env.admin.insecure_clone(); // path A: the junior is the marketauth
    let junior_paid = w.junior_release_resolved(&jr);
    let left = w.tok(&w.env.vault) as u128;
    eprintln!("ANVIL hlock: vault tokens {v_tokens0} -> {left}; winner {paid_t} seniors {senior_paid} junior {junior_paid}");
    // Sieve additions: no value stranded and seniors actually paid.
    assert!(senior_paid > 0, "seniors must be paid after the Recovery exit");
    assert!(left <= 2_000, "value stranded after every exit: {left} atoms left in the vault");
}

// ═════════════ NEW P3 LOSS RULE (user decision 2026-09-30): junior first, then Earn seniors
// pro rata; winners are NEVER haircut. h-lock/bankrupt only once seniors are exhausted. ═════════════

/// Runs the full exit (Live convert+withdraw if possible, else resolve path) and returns
/// (winner_received, senior_paid_per_senior, junior_paid, vault_left).
fn lossrule_exit(w: &mut P3, seniors: &[(Keypair, Pubkey)], t: &Keypair, tp: Pubkey) -> (u128, Vec<u128>, u128, u128) {
    let m = w.env.market;
    let lp = w.lp;
    let mut winner = 0u128;
    // Live: winner converts its whole PnL and withdraws everything.
    for _ in 0..10 {
        let s = w.slot() + 5;
        w.env.svm.warp_to_slot(s);
        let _ = w.crank(lp);
        let _ = w.crank(tp);
        let pnl = w.env.portfolio_state(tp).pnl;
        if pnl > 0 {
            let (pid, _, pep) = w.env.portfolio_identity(tp);
            let _ = w.send(ProgInstruction::ConvertReleasedPnl { portfolio_id: pid, position_epoch: pep, amount: pnl as u128 },
                vec![AccountMeta::new(t.pubkey(), true), AccountMeta::new(m, false), AccountMeta::new(tp, false)], &[t]);
        }
        if w.env.portfolio_state(tp).pnl <= 0 { break; }
    }
    let cap = w.env.portfolio_state(tp).capital;
    if cap > 0 && w.env.portfolio_state(tp).pnl <= 0 {
        let dest = w.token(t.pubkey(), 0);
        let (pid, seq, _) = w.env.portfolio_identity(tp);
        let r = w.send(ProgInstruction::Withdraw { portfolio_id: pid, expected_sequence: seq, amount: cap },
            vec![AccountMeta::new(t.pubkey(), true), AccountMeta::new(m, false), AccountMeta::new(tp, false), AccountMeta::new(dest, false),
                 AccountMeta::new(w.env.vault, false), AccountMeta::new_readonly(w.env.vault_authority, false), AccountMeta::new_readonly(spl_token::ID, false)], &[t]);
        if r.is_ok() { winner += w.tok(&dest) as u128; }
    }
    eprintln!("lossrule: Live winner received {winner}; trader pnl now {}", w.env.portfolio_state(tp).pnl);
    // Resolve (admin) and finish everyone on the resolved path.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { w.env.resolve(); }));
    let jo = w.env.admin.pubkey();
    for _ in 0..6 {
        let _ = w.settle_resolved(jo, 0);
        let _ = w.settle_resolved(jo, 1);
        let dest = w.token(t.pubkey(), 0);
        let nft = Pubkey::find_program_address(&[b"nft_registry", m.as_ref()], &w.env.program_id).0;
        let _ = w.send(ProgInstruction::CloseResolved { fee_rate_per_slot: 0 }, vec![
            AccountMeta::new_readonly(t.pubkey(), false), AccountMeta::new(m, false), AccountMeta::new(tp, false),
            AccountMeta::new(dest, false), AccountMeta::new(w.env.vault, false), AccountMeta::new_readonly(w.env.vault_authority, false),
            AccountMeta::new_readonly(spl_token::ID, false), AccountMeta::new_readonly(nft, false)], &[]);
        winner += w.tok(&dest) as u128;
        let s = w.slot() + 50;
        w.env.svm.warp_to_slot(s);
    }
    let _ = w.terminal_cleanup(&[(tp, t.pubkey())]);
    let mut per = Vec::new();
    for (k, ata) in seniors {
        let shares = w.tok(ata) as u128;
        if shares == 0 { per.push(0); continue; }
        let _ = w.request_redeem(k, *ata, shares);
        let (mut dest, mut r) = w.execute_redeem(k, true);
        if r.is_err() { let x = w.execute_redeem_domain(k, 1); dest = x.0; r = x.1; }
        per.push(if r.is_ok() { w.tok(&dest) as u128 } else { 0 });
    }
    let jr = w.env.admin.insecure_clone();
    let junior = w.junior_release_resolved(&jr);
    let left = w.tok(&w.env.vault) as u128;
    (winner, per, junior, left)
}

/// Rule 1: a winner is paid IN FULL after a vault-LP loss beyond the junior; seniors absorb
/// exactly the shortfall, pro rata; conservation (<= dust left).
#[allow(dead_code)]
fn lossrule_winner_paid_in_full_seniors_absorb_exact_shortfall_pro_rata() {
    let (d0, d1, junior) = (9_000_000u64, 1_000_000u64, 1_000_000u64);
    let (mut w, seniors, (t, tp)) = q1_world(d0, d1, junior, 6);
    let t0 = w.env.portfolio_state(tp);
    let (cap0, pnl0) = (t0.capital, t0.pnl.max(0) as u128);
    let lpp = w.env.svm.get_account(&w.lp).and_then(|a| state::read_portfolio(&a.data).ok()).map(|p| (p.capital, p.pnl));
    let g = w.env.market_state().1;
    eprintln!("lossrule start: trader cap {cap0} pnl {pnl0}; LP {:?}; hlock {} C {}", lpp, g.bankruptcy_hlock_active, w.c());
    assert!(pnl0 > junior as u128, "vacuity: the LP loss must exceed the junior");
    let (winner, per, jr_paid, left) = lossrule_exit(&mut w, &seniors, &t, tp);
    let shortfall = pnl0 - junior as u128;
    let c = (d0 + d1) as u128;
    let expected_total = c - shortfall;
    let senior_total: u128 = per.iter().sum();
    eprintln!("lossrule: winner {winner} (owed {} = cap {cap0} + pnl {pnl0}); seniors {per:?} total {senior_total} (expected {expected_total} = C {c} - shortfall {shortfall}); junior {jr_paid}; left {left}", cap0 + pnl0);
    assert!(winner + 2 >= cap0 + pnl0, "RULE: winners are never haircut: received {winner} < owed {}", cap0 + pnl0);
    assert!(senior_total + 2_000 >= expected_total && senior_total <= expected_total + 2_000, "RULE: seniors absorb exactly the shortfall: {senior_total} vs {expected_total}");
    // pro rata: each senior's loss share proportional to its principal (+-2 atoms rounding, dead shares)
    let shares = [d0 as u128, d1 as u128];
    for (i, p) in per.iter().enumerate() {
        let fair = shares[i] * expected_total / c;
        assert!((*p as i128 - fair as i128).abs() <= 2_000, "RULE: senior {i} paid {p}, pro-rata share {fair}");
    }
    assert_eq!(jr_paid, 0, "junior is wiped first");
    assert!(left <= 2_000, "conservation: {left} left in the vault");
}

/// Rule 2: while seniors still cover the loss, the market must NOT enter bankruptcy h-lock.
/// Then with tiny seniors (loss > junior + seniors) h-lock/bankruptcy is reachable.
#[allow(dead_code)]
fn lossrule_hlock_only_after_seniors_exhausted() {
    let (w, _s, _t) = q1_world(9_000_000, 1_000_000, 1_000_000, 6);
    let g = w.env.market_state().1;
    eprintln!("lossrule big seniors: hlock {} loss_stale {}", g.bankruptcy_hlock_active, g.loss_stale_active);
    assert!(!g.bankruptcy_hlock_active, "RULE: seniors (C 10M) cover a ~1.6M shortfall, so no bankruptcy h-lock");
    let (w2, _s2, (_t2, tp2)) = q1_world(200_000, 100_000, 100_000, 6);
    let g2 = w2.env.market_state().1;
    let pnl = w2.env.portfolio_state(tp2).pnl;
    eprintln!("lossrule tiny seniors: hlock {} trader pnl {pnl} C {}", g2.bankruptcy_hlock_active, w2.c());
    // Vacuity: the loss must exceed junior + seniors for the second leg to mean anything.
    assert!(pnl as i128 > 400_000, "vacuity: loss must exceed junior + seniors");
    assert!(g2.bankruptcy_hlock_active || g2.loss_stale_active, "RULE: once junior + seniors are exhausted, the bankrupt/h-lock path is reachable");
}

// ═════════════════════════ P3 senior-draw FINAL acceptance tests (Anvil) ═════════════════════════

fn st_u128(w: &P3, off: usize) -> u128 {
    u128::from_le_bytes(w.state()[16 + off..16 + off + 16].try_into().unwrap())
}
/// VaultLpStateV18: C @128, senior_drawn @224, senior_draw_outstanding @240.
fn drawn(w: &P3) -> u128 { st_u128(w, 224) }
fn outstanding(w: &P3) -> u128 { st_u128(w, 240) }

/// Conservation after every step: every minted token is held somewhere we track (the vault is in
/// the set), and the engine's vault counter equals the vault's SPL balance.
fn conserved(w: &P3, tag: &str) {
    let g = w.env.market_state().1;
    assert_eq!(w.held(), w.minted, "{tag}: tokens not conserved");
    assert_eq!(g.vault, w.tok(&w.env.vault) as u128, "{tag}: engine vault != SPL vault");
}

/// World with seniors (d0, d1), a junior, a long vs the vault LP and `pushes` +24% marks with ONLY
/// the trader cranked (the vault LP is NOT refreshed during the move). Returns before any close.
fn underwater_world(d0: u64, d1: u64, junior: u64, pushes: usize) -> (P3, Vec<(Keypair, Pubkey)>, (Keypair, Pubkey)) {
    let mut w = P3::new();
    w.create_vault();
    let s0 = Keypair::new();
    let s1 = Keypair::new();
    let a0 = w.earn_deposit_domain(&s0, d0, false, 0).expect("75 d0");
    let a1 = w.earn_deposit_domain(&s1, d1, false, 1).expect("75 d1");
    let admin = w.env.admin.insecure_clone();
    w.init_vault_lp(&admin, 1_000).unwrap();
    let up = w.upgrade.insecure_clone();
    w.set_risk(&up, 0).unwrap();
    w.junior_deposit(&admin, junior).unwrap();
    let (t, tp) = w.trader(50_000_000);
    w.trade_vs_lp(&t, tp, 3 * U).unwrap();
    MARK.with(|c| c.set(PRICE));
    for _ in 0..pushes {
        let m = MARK.with(|c| c.get()) * 124 / 100;
        MARK.with(|c| c.set(m));
        w.push(m);
        w.catch_up(&[tp], 30);
    }
    (w, vec![(s0, a0), (s1, a1)], (t, tp))
}

fn crank_lp_until_current(w: &mut P3) {
    // max_accrual_dt caps each crank's catch-up; crank at the same slot until the LP is touched.
    let lp = w.lp;
    for _ in 0..60 {
        let _ = w.crank(lp);
        if w.env.market_state().1.assets[0].slot_last >= w.slot() { break; }
    }
    let _ = w.crank(lp);
}

fn redeem_ro(w: &mut P3, who: &Keypair) -> Result<u64, String> {
    let red = state::derive_lp_redemption(&w.env.program_id, &w.registry, &who.pubkey()).0;
    let dest = w.token(who.pubkey(), 0);
    let payer = w.env.payer.pubkey();
    let metas = vec![
        AccountMeta::new(payer, true),
        AccountMeta::new(w.env.market, false),
        AccountMeta::new(w.registry, false),
        AccountMeta::new(red, false),
        AccountMeta::new(w.lp_mint, false),
        AccountMeta::new(w.escrow, false),
        AccountMeta::new(w.env.vault, false),
        AccountMeta::new_readonly(w.env.vault_authority, false),
        AccountMeta::new(w.ledger0, false),
        AccountMeta::new(dest, false),
        AccountMeta::new_readonly(spl_token::ID, false),
        AccountMeta::new(w.ledger1, false),
        AccountMeta::new(who.pubkey(), false),
        AccountMeta::new(w.state_pda, false),
        AccountMeta::new_readonly(w.lp, false), // READ-ONLY vault LP (the SDK's shape)
    ];
    bound_cooldown_wait(&mut w.env.svm);
    w.send(ProgInstruction::ExecuteRedemption { domain: 0 }, metas, &[])
}

fn recall(w: &mut P3, amount: u128) -> Result<u64, String> {
    let payer = w.env.payer.insecure_clone();
    let mut b = amount.to_le_bytes().to_vec();
    b.extend_from_slice(&0u16.to_le_bytes());
    let metas = vec![
        AccountMeta::new(payer.pubkey(), true),
        AccountMeta::new(w.env.market, false),
        AccountMeta::new_readonly(w.registry, false),
        AccountMeta::new(w.state_pda, false),
        AccountMeta::new(w.lp, false),
        AccountMeta::new(w.ledger0, false),
        AccountMeta::new(w.ledger1, false),
        AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
    ];
    w.send_raw(raw(98, &b), metas, &[&payer])
}

// ═══════════════════════════════ Phase 4 Wave D: tags 116 / 111 / 112 ═══════════════════════════
//
// Spec: `~/percolator-ops/ledger/phase4-design-2026-10-05.md` item 6 (insurance units + G9) and
// item 5 (bound-vault rescue). Run with INDEP_WRAPPER_SO=target/deploy/percolator_prog.so.

const INS_REFUSED: u32 = 116;
const RESCUE_REFUSED_C: u32 = 114;
const RESCUE_FLOOR_C: u32 = 115;

fn units_pda(w: &P3) -> Pubkey {
    state::derive_insurance_units(&w.env.program_id, &w.env.market).0
}
fn units(w: &P3) -> Option<state::InsuranceUnitsV20> {
    w.env.svm.get_account(&units_pda(w)).and_then(|a| state::read_insurance_units(&a.data).ok())
}
/// authfreeze-d5d3ee7: InitMarket now births asset 0's insurance authority + operator = the market's stake
/// `vault_auth` and FROZEN, so a creator-held (wallet) insurance authority is unreachable for new markets and the
/// creator's insurance income flows through the stake pool. The tests that call this exercise the units /
/// payout code for a creator-held authority (GH#654, U-2, R2), which still exists for PRE-FREEZE markets: the
/// state is planted directly (keys = the creator, FROZEN bit cleared) instead of dropping the coverage.
fn plant_pre_freeze_wallet_authority(w: &mut P3) {
    let admin = w.env.admin.pubkey().to_bytes();
    let mut acct = w.env.svm.get_account(&w.env.market).unwrap();
    let mut p = state::read_asset_oracle_profile(&acct.data, 0).unwrap();
    p.insurance_authority = admin;
    p.insurance_operator = admin;
    p._padding0[1] &= !0x10;
    state::write_asset_oracle_profile(&mut acct.data, 0, &p).unwrap();
    w.env.svm.set_account(w.env.market, acct).unwrap();
}

fn p4_flags(w: &P3) -> u8 {
    let data = w.env.svm.get_account(&w.env.market).unwrap().data;
    state::read_asset_oracle_profile(&data, 0).unwrap()._padding0[1]
}
fn backstop_st(w: &P3) -> u64 {
    u64::from_le_bytes(w.state()[16 + 216..16 + 224].try_into().unwrap())
}
fn has(r: &Result<u64, String>, c: u32) -> bool {
    r.as_ref().err().map_or(false, |e| code(e) == Some(c))
}
fn set_units(w: &mut P3, f: impl FnOnce(&mut state::InsuranceUnitsV20)) {
    let k = units_pda(w);
    let mut acct = w.env.svm.get_account(&k).unwrap();
    let mut u = state::read_insurance_units(&acct.data).unwrap();
    f(&mut u);
    state::write_insurance_units(&mut acct.data, &u).unwrap();
    w.env.svm.set_account(k, acct).unwrap();
}

/// Tag 9 by the asset-0 insurance authority (the creator: admin), optionally with the units ledger.
fn top_up_9(w: &mut P3, amount: u64, with_units: bool) -> Result<u64, String> {
    let admin = w.env.admin.insecure_clone();
    let src = w.token(admin.pubkey(), amount);
    let authority_epoch = w.env.control_sequences(0).authority_epoch;
    let mut metas = vec![
        AccountMeta::new(admin.pubkey(), true),
        AccountMeta::new(w.env.market, false),
        AccountMeta::new(src, false),
        AccountMeta::new(w.env.vault, false),
        AccountMeta::new_readonly(spl_token::ID, false),
    ];
    if with_units {
        metas.push(AccountMeta::new(units_pda(w), false));
    }
    w.send(
        ProgInstruction::TopUpInsurance { market_id: 1, intent_id: next_intent_id(), amount: amount as u128, authority_epoch },
        metas,
        &[&admin],
    )
}

/// Tag 57 (asset 0) by `who` (the creator: admin), to a fresh token account it owns.
fn withdraw_57(w: &mut P3, amount: u128, with_units: bool) -> (Pubkey, Result<u64, String>) {
    let admin = w.env.admin.insecure_clone();
    let dest = w.token(admin.pubkey(), 0);
    let authority_epoch = w.env.insurance_withdraw_authority_epoch(0, &admin.pubkey());
    let market_id = state::read_market_trade_preflight(&w.env.svm.get_account(&w.env.market).unwrap().data, 0).unwrap().3;
    let mut metas = vec![
        AccountMeta::new(admin.pubkey(), true),
        AccountMeta::new(w.env.market, false),
        AccountMeta::new(dest, false),
        AccountMeta::new(w.env.vault, false),
        AccountMeta::new_readonly(w.env.vault_authority, false),
        AccountMeta::new_readonly(spl_token::ID, false),
    ];
    if with_units {
        metas.push(AccountMeta::new(units_pda(w), false));
    }
    let r = w.send(ProgInstruction::WithdrawInsuranceAsset { market_id, asset_index: 0, amount, authority_epoch }, metas, &[&admin]);
    (dest, r)
}

fn init_units(w: &mut P3) -> Result<u64, String> {
    let payer = w.env.payer.pubkey();
    let metas = vec![
        AccountMeta::new(payer, true),
        AccountMeta::new(w.env.market, false),
        AccountMeta::new(units_pda(w), false),
        AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
    ];
    w.send(ProgInstruction::InitInsuranceUnits, metas, &[])
}

fn last_logs_of_draw() -> Vec<String> {
    last_logs()
}

fn backstop_111(w: &mut P3, mode: u8, max_amount: u128, with_units: bool) -> Result<u64, String> {
    let payer = w.env.payer.pubkey();
    let mut metas = vec![
        AccountMeta::new(payer, true),
        AccountMeta::new(w.env.market, false),
        AccountMeta::new_readonly(w.registry, false),
        AccountMeta::new(w.state_pda, false),
        AccountMeta::new(w.lp, false),
        AccountMeta::new(w.ledger0, false),
        AccountMeta::new(w.ledger1, false),
    ];
    if with_units {
        metas.push(AccountMeta::new(units_pda(w), false));
    }
    w.send(ProgInstruction::InsuranceBackstopDraw { mode, max_amount }, metas, &[])
}

/// The G9 world: seniors (2,500,000 over both pots) large enough that, under R-1 (2), the
/// insurance they unlock (`senior_drawn - outstanding`) covers the deficit left after they are
/// exhausted (round 1 used 150,000 of seniors, i.e. the dust-senior case the re-review flagged).
fn g9_world() -> (P3, Vec<(Keypair, Pubkey)>, (Keypair, Pubkey)) {
    let (d0, d1, pushes) = G9W.with(|c| c.get());
    underwater_world(d0, d1, 1_000_000, pushes)
}
thread_local! { static G9W: std::cell::Cell<(u64, u64, usize)> = const { std::cell::Cell::new((1_500_000, 1_000_000, 8)) }; }

/// W-2: wait out the G9 delay with the book kept current (mark re-pushed, ports cranked).
fn g9_wait(w: &mut P3, ports: &[Pubkey], slots: u64) {
    let mark = MARK.with(|c| c.get());
    let target = w.slot() + slots;
    w.env.svm.warp_to_slot(target);
    w.env.push_auth_mark_for_asset_as_admin(0, target, mark);
    let lp = w.lp;
    for _ in 0..2 {
        for p in ports {
            let _ = w.crank(*p);
        }
        let _ = w.crank(lp);
    }
}

/// W-2 two-step G9: PROPOSE (mode 2), wait `G9_DELAY_SLOTS`, DRAW (mode 0).
fn g9(w: &mut P3, ports: &[Pubkey]) -> Result<u64, String> {
    backstop_111(w, 2, 0, true)?;
    g9_wait(w, ports, percolator_prog::p4_rescue_ins::G9_DELAY_SLOTS);
    backstop_111(w, 0, 0, true)
}

/// The fill-time halt mirror of asset 0 (`AssetVaultLpDrawV18::outstanding_mirror_atoms`).
fn halt_mirror(w: &P3) -> u128 {
    let mut d = w.env.svm.get_account(&w.env.market).unwrap().data;
    let (_, g) = state::market_view_mut(&mut d).unwrap();
    state::asset_vault_lp_draw_from_wrapper_bytes(&g.markets[0].wrapper[..]).unwrap().outstanding_mirror_atoms
}

/// Tag 112 on the bound vault (tag-75 accounts + bound tail).
fn rescue_bound(w: &mut P3, who: &Keypair, amount: u64) -> Result<u64, String> {
    w.env.ensure_signer_account(who.pubkey());
    let ata = w.lp_share_ata(who.pubkey());
    let src = w.token(who.pubkey(), amount);
    let metas = vec![
        AccountMeta::new(who.pubkey(), true),
        AccountMeta::new(w.env.market, false),
        AccountMeta::new(w.registry, false),
        AccountMeta::new(w.lp_mint, false),
        AccountMeta::new(ata, false),
        AccountMeta::new(src, false),
        AccountMeta::new(w.env.vault, false),
        AccountMeta::new(w.ledger0, false),
        AccountMeta::new_readonly(spl_token::ID, false),
        AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
        AccountMeta::new(w.ledger1, false),
        AccountMeta::new(w.state_pda, false),
        AccountMeta::new(w.lp, false),
    ];
    w.send(ProgInstruction::RescueDeposit { tranche: 0, amount, min_shares: 1 }, metas, &[who])
}

/// U-1: tag 116 creates the ledger (existing asset-0 insurance -> creator units 1:1) and sets
/// the profile flag; from then on a tag-9 top-up WITHOUT the ledger is refused (fail closed) and
/// one WITH it mints at the entry price. An oracle reconfiguration (62) keeps the flag.
#[test]
fn units_init_flag_and_fail_closed_topups() {
    let mut w = P3::new();
    top_up_9(&mut w, 1_000_000, false).expect("tag 9 before units");
    // merged tree: a new profile carries Wave A's bit2 (EXIT_REQUIRES_LOSS_CURRENT) and (authfreeze-d5d3ee7) bit4
    // INSURANCE_AUTH_FROZEN from InitMarket; bit0 only after 116
    assert_eq!(p4_flags(&w), 0x14);
    init_units(&mut w).expect("116 create");
    let u = units(&w).expect("ledger");
    assert_eq!(p4_flags(&w), 0x15, "INS_UNITS_REQUIRED (bit0) | EXIT_REQUIRES_LOSS_CURRENT (bit2) | FROZEN (bit4)");
    assert!(u.units_creator >= 1_000_000 && u.units_stake == 0 && u.units_total == u.units_creator);
    assert_eq!(u.units_total, u.snap_insurance_mint_atoms, "genesis 1:1 at the entry reading");
    // NEGATIVE CONTROL: the units gate is fail-closed.
    let r = top_up_9(&mut w, 500_000, false);
    assert!(has(&r, INS_REFUSED), "tag 9 without the ledger must be refused: {r:?}");
    let (u0, i0) = (u.units_total, u.snap_insurance_mint_atoms);
    top_up_9(&mut w, 500_000, true).expect("tag 9 with the ledger");
    let u1 = units(&w).unwrap();
    assert_eq!(u1.units_creator - u.units_creator, 500_000u128 * u0 / i0, "mint floor(x*U/I)");
    assert!(percolator_prog::p4_rescue_ins::ins_mint_no_dilution(i0, u0, 500_000, u1.units_total - u0));
    // The flag survives an oracle reconfiguration (profile literal rebuild).
    let s = w.slot() + 1;
    w.env.svm.warp_to_slot(s);
    w.env.configure_auth_mark_for_asset_as_admin(0, s, PRICE);
    assert_eq!(p4_flags(&w) & 1, 1, "62 must carry p4_flags");
    // 116 again only refreshes the snapshot.
    let s2 = w.slot() + 5;
    w.env.svm.warp_to_slot(s2);
    init_units(&mut w).expect("116 refresh");
    let u2 = units(&w).unwrap();
    assert_eq!(u2.snap_slot, s2);
    assert_eq!(u2.units_total, u1.units_total, "refresh mints nothing");
}

/// U-2 (I-S3, the class bound): a withdrawal burns ceil(a*U/I_free) of the CALLER's class and
/// can never take another class's insurance. With half the units in the stake class, the creator
/// can withdraw its half's value but not one unit more; without the ledger the path is refused.
#[test]
fn units_withdrawal_bounded_by_class() {
    let mut w = P3::new();
    plant_pre_freeze_wallet_authority(&mut w); // authfreeze-d5d3ee7: pre-freeze creator-held authority
    top_up_9(&mut w, 2_000_000, false).unwrap();
    init_units(&mut w).unwrap();
    // Model a stake class holding half (as if the bound pool had topped up the other half).
    set_units(&mut w, |u| {
        u.units_stake = u.units_total / 2;
        u.units_creator = u.units_total - u.units_stake;
    });
    let u = units(&w).unwrap();
    let free = u.snap_insurance_free_atoms;
    assert!(free > 0, "vacuity: withdrawable insurance");
    let creator_value = u.units_creator * free / u.units_total;
    let (_, no_units) = withdraw_57(&mut w, 1_000, false);
    assert!(has(&no_units, INS_REFUSED), "57 without the ledger: {no_units:?}");
    let (_, too_much) = withdraw_57(&mut w, creator_value + 1, true);
    assert!(has(&too_much, INS_REFUSED), "creator over its class: {too_much:?}");
    let a = creator_value / 2;
    let (dest, ok) = withdraw_57(&mut w, a, true);
    ok.expect("creator within its class");
    assert_eq!(w.tok(&dest) as u128, a);
    let u1 = units(&w).unwrap();
    let burned = u.units_creator - u1.units_creator;
    assert_eq!(burned, (a * u.units_total).div_ceil(free), "burn = ceil(a*U/I_free)");
    assert_eq!(u1.units_stake, u.units_stake, "the stake class is untouched");
    assert!(percolator_prog::p4_rescue_ins::ins_burn_no_dilution(free, u.units_total, a, burned));
    conserved(&w, "after 57");
}

/// Seed insurance (creator), create the units ledger, and split the units 50/50 between the two
/// classes, so that pro-rata effects are visible on both.
fn seed_units(w: &mut P3, insurance: u64) {
    top_up_9(w, insurance, false).expect("seed insurance");
    init_units(w).expect("116");
    set_units(w, |u| {
        u.units_stake = u.units_total / 2;
        u.units_creator = u.units_total - u.units_stake;
    });
}

/// G9-1 (I-S5, the order): with senior backing able to fund the deficit, tag 111 is refused
/// (the seniors go first); nothing moves.
#[test]
fn g9_refused_while_seniors_can_fund() {
    let (mut w, _s, _t) = underwater_world(9_000_000, 1_000_000, 1_000_000, 6);
    seed_units(&mut w, 20_000_000);
    let ins0 = w.env.market_state().1.insurance;
    let r = backstop_111(&mut w, 0, 0, true);
    eprintln!("G9-1: 111 -> {:?} | backstop {} | drawn {} outstanding {}", r.as_ref().map_err(|e| code(e)), backstop_st(&w), drawn(&w), outstanding(&w));
    assert!(has(&r, INS_REFUSED), "G9 before the seniors are exhausted must be refused: {r:?}");
    // Non-vacuity: refused by the ORDER rule (a deficit exists, seniors still hold value), not by
    // a missing deficit or account.
    let e = r.as_ref().unwrap_err();
    let i = e.find("p4_backstop_not_due").expect("refused by backstop_due");
    let field = |k: &str| -> u128 {
        let j = e[i..].find(k).unwrap() + i + k.len();
        e[j..].chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().unwrap()
    };
    let (deficit, drawable, senior_nav) = (field("deficit="), field("drawable="), field("senior_nav="));
    eprintln!("G9-1: deficit {deficit} drawable {drawable} senior_nav {senior_nav}");
    assert!(deficit > 0 || drawable + senior_nav > 0, "vacuity");
    assert!(drawable > 0 || senior_nav > 0, "seniors still hold value");
    assert_eq!(w.env.market_state().1.insurance, ins0);
    assert_eq!(backstop_st(&w), 0);
}

/// G9-2 (I-S5, I-S3 loss pro rata): seniors EXHAUSTED by the draw, deficit left: tag 111 moves
/// min(deficit, I_free, 50% cap) of asset-0 insurance into the vault LP, books it on both ledgers,
/// and every unit (both classes) loses the same fraction; vault conservation holds; the junior is
/// halted while the backstop is outstanding; the dead vault cannot be rescued (115).
#[test]
fn g9_draws_after_exhaustion_bounded_pro_rata() {
    let (mut w, _s, (_tk, tp)) = g9_world();
    seed_units(&mut w, 20_000_000);
    // Without the ledger on a units market: refused before anything moves.
    let r0 = backstop_111(&mut w, 0, 0, false);
    assert!(r0.is_err(), "111 without the units ledger");
    backstop_111(&mut w, 2, 0, true).expect("G9 propose");
    g9_wait(&mut w, &[tp], percolator_prog::p4_rescue_ins::G9_DELAY_SLOTS);
    init_units(&mut w).expect("refresh");
    let u0 = units(&w).unwrap();
    let ins0 = w.env.market_state().1.insurance;
    let r = backstop_111(&mut w, 0, 0, true);
    let lp = w.lp_state();
    eprintln!("G9-2: 111 -> {:?} | backstop {} | drawn {} outstanding {} | lp cap {} pnl {} | ins {} -> {}", r.as_ref().map_err(|e| code(e)), backstop_st(&w), drawn(&w), outstanding(&w), lp.capital, lp.pnl, ins0, w.env.market_state().1.insurance);
    r.expect("G9 due after the seniors are exhausted");
    let b = backstop_st(&w) as u128;
    assert!(b > 0, "vacuity: a backstop moved");
    let ins1 = w.env.market_state().1.insurance;
    assert_eq!(ins0 - ins1, b, "insurance fell by exactly the moved amount");
    // v2.2 fill events: the DRAW (mode 0) emitted ONE MOVE (G9): the amount moved from insurance
    // into the vault LP's capital and the receivable left outstanding (the first draw: equal).
    assert_eq!(
        fill_events::wrapper_events(&last_logs_of_draw(), &w.env.program_id),
        vec![fill_events::Event::Move {
            ix_tag: 111,
            market: w.env.market,
            sub: 2,
            asset_index: 0,
            a: b as u64,
            b: b as u64,
            c: 0,
        }]
    );
    assert!(b <= (u0.snap_insurance_mint_atoms * 5_000) / 10_000, "50% cap");
    assert!(b <= (u0.snap_insurance_mint_atoms * 2_000) / 10_000, "W-2 per-epoch 20% cap");
    assert_eq!(halt_mirror(&w), outstanding(&w) + b, "W-9: the fill halt mirror carries the backstop");
    let u1 = units(&w).unwrap();
    assert_eq!(u1.backstop_receivable_atoms, b, "receivable mirrored");
    assert_eq!((u1.units_total, u1.units_stake, u1.units_creator), (u0.units_total, u0.units_stake, u0.units_creator), "U unchanged");
    // Pro rata at the exit reading: both classes' value fell by the same fraction.
    let vs0 = u0.units_stake * u0.snap_insurance_free_atoms / u0.units_total;
    let vc0 = u0.units_creator * u0.snap_insurance_free_atoms / u0.units_total;
    let vs1 = u1.units_stake * u1.snap_insurance_free_atoms / u1.units_total;
    let vc1 = u1.units_creator * u1.snap_insurance_free_atoms / u1.units_total;
    assert!(vs1 < vs0 && vc1 < vc0, "both classes absorb the loss");
    assert!((vs1 * vc0).abs_diff(vc1 * vs0) <= vc0 + vs0, "same fraction: {vs1}/{vs0} vs {vc1}/{vc0}");
    conserved(&w, "after G9");
    // The junior may not withdraw while the backstop is owed.
    let admin = w.env.admin.insecure_clone();
    let (_, jw) = w.junior_withdraw(&admin, admin.pubkey(), 1);
    assert!(jw.is_err(), "junior halted while backstop outstanding");
    // The vault is dead (seniors exhausted, backstop owed): a rescue is refused at the floor.
    let rescuer = Keypair::new();
    let rr = rescue_bound(&mut w, &rescuer, 200_000_000);
    eprintln!("G9-2: rescue -> {:?}", rr.as_ref().map_err(|e| code(e)));
    assert!(has(&rr, RESCUE_FLOOR_C) || has(&rr, RESCUE_REFUSED_C), "dead vault not rescuable: {rr:?}");
}

/// G9-3 (I-S6): RESTORE repays the backstop from the vault LP's free equity back into asset-0
/// insurance; unit value recovers; the receivable falls on both ledgers.
#[test]
fn g9_restore_repays_backstop_first() {
    let (mut w, _s, (t, tp)) = g9_world();
    seed_units(&mut w, 20_000_000);
    g9(&mut w, &[tp]).expect("draw");
    let b0 = backstop_st(&w) as u128;
    assert!(b0 > 0);
    // Restore while the LP is still under water: nothing to repay.
    let early = backstop_111(&mut w, 1, 0, true);
    eprintln!("G9-3: early restore -> {:?}", early.as_ref().map_err(|e| code(e)));
    assert!(early.is_err(), "no repayment from a deficit");
    // The market falls back: the LP (short) recovers, then the trader closes (LP flat).
    for _ in 0..8 {
        let m = MARK.with(|c| c.get()) * 80 / 100;
        MARK.with(|c| c.set(m.max(PRICE / 4)));
        w.push(m.max(PRICE / 4));
        let lp = w.lp;
        w.catch_up(&[tp, lp], 30);
    }
    for _ in 0..8 {
        let pos = w.pos(tp);
        if pos == 0 { break; }
        let r = w.trade_vs_lp(&t, tp, -pos);
        eprintln!("G9-3: close -> {:?}", r.as_ref().map_err(|e| code(e)));
        let lp = w.lp;
        w.catch_up(&[tp, lp], 5);
    }
    // Keeper sequence: convert the vault LP's released PnL into capital (tag 100), then restore.
    for _ in 0..6 {
        let pnl = w.lp_state().pnl;
        if pnl <= 0 { break; }
        let payer = w.env.payer.pubkey();
        let (m, st, lpk) = (w.env.market, w.state_pda, w.lp);
        let rc = w.send(ProgInstruction::VaultLpConvertPnl { amount: pnl as u128 },
            vec![AccountMeta::new(payer, true), AccountMeta::new(m, false), AccountMeta::new_readonly(st, false), AccountMeta::new(lpk, false)], &[]);
        eprintln!("G9-3: convert {pnl} -> {:?}", rc.as_ref().map_err(|e| code(e)));
        w.catch_up(&[tp, lpk], 5);
    }
    let lp = w.lp_state();
    eprintln!("G9-3: lp cap {} pnl {} legs {}", lp.capital, lp.pnl, lp.legs.iter().filter(|l| l.active).count());
    let u0 = units(&w).unwrap();
    let ins0 = w.env.market_state().1.insurance;
    let r = backstop_111(&mut w, 1, 0, true);
    eprintln!("G9-3: restore -> {:?} | backstop {} -> {}", r.as_ref().map_err(|e| code(e)), b0, backstop_st(&w));
    r.expect("restore");
    let b1 = backstop_st(&w) as u128;
    let repaid = b0 - b1;
    assert!(repaid > 0, "vacuity: something was repaid");
    // v2.2 fill events: the RESTORE (mode 1) emitted ONE MOVE (G9): the capital repaid into
    // insurance and the receivable still outstanding.
    assert_eq!(
        fill_events::wrapper_events(&last_logs(), &w.env.program_id),
        vec![fill_events::Event::Move {
            ix_tag: 111,
            market: w.env.market,
            sub: 2,
            asset_index: 0,
            a: repaid as u64,
            b: b1 as u64,
            c: 1,
        }]
    );
    assert_eq!(w.env.market_state().1.insurance - ins0, repaid, "insurance restored by exactly the repayment");
    let u1 = units(&w).unwrap();
    assert_eq!(u1.backstop_receivable_atoms, b1);
    assert!(u1.snap_insurance_free_atoms > u0.snap_insurance_free_atoms, "unit value recovers");
    conserved(&w, "after restore");
}

/// Bound rescue control (I-RS3): a healthy bound vault is not impaired, so tag 112 is refused
/// (use tag 75) and nothing moves.
#[test]
fn rescue_bound_refused_when_not_impaired() {
    let s0 = Keypair::new();
    let (mut w, _atas) = P3::bound(&[(&s0, 5_000_000)], 1_000_000, 1_000);
    let vault0 = w.tok(&w.env.vault);
    let r = Keypair::new();
    let res = rescue_bound(&mut w, &r, 200_000_000);
    assert!(has(&res, RESCUE_REFUSED_C), "{res:?}");
    assert_eq!(w.tok(&w.env.vault), vault0);
}

// ═══════════════════════ Phase 4 Wave D: cross-program stake v5 <-> wrapper ══════════════════════
//
// The REAL percolator-stake v5 `.so` (../percolator-stake/target/deploy, built with
// `--features devnet`, i.e. at A6DVNubv (v2.1 fresh id), the id this wrapper's devnet build pins) runs against the
// wrapper in the same LiteSVM. Stake pools are crafted at the exact v5 byte layout (480 B; the
// wrapper test crate does not link percolator-stake), then driven through real stake
// instructions: bind (19), burn (21), deposit with consent (1), sync (31), withdraw (2),
// propose/commit target (32/33), the removed flush (3).

const STAKE_PID: Pubkey = percolator_prog::constants::STAKE_PROGRAM_ID;
const ST_CONSENT_REQUIRED: u32 = 33;
/// Stake `CONSENT_VERSION_FIRST_LOSS` (v2: S-5 binds the deployment parameters; G9 disclosed).
const CONSENT: u8 = 2;
const ST_READINGS_DIVERGED: u32 = 44;
const ST_UNITS_MISMATCH: u32 = 45;
const ST_DEPRECATED_V5: u32 = 34;
const ST_LIQUIDITY_BUFFER: u32 = 36;
const ST_SYNC_COOLDOWN: u32 = 37;
const ST_NOT_PROTOCOL_AUTHORITY: u32 = 39;
const ST_NO_PENDING_TARGET: u32 = 40;

fn stake_so() -> Vec<u8> {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../percolator-stake/target/deploy/percolator_stake.so");
    std::fs::read(&p).unwrap_or_else(|e| panic!("stake v5 .so required at {} ({e}); build percolator-stake feat/v22-stake-v5 with --features devnet", p.display()))
}

struct Pool {
    pda: Pubkey,
    vault_auth: Pubkey,
    vault: Pubkey,
    lp_mint: Pubkey,
}

fn sm_mint_data(authority: Pubkey) -> Vec<u8> {
    use solana_sdk::program_pack::Pack;
    let mut d = vec![0u8; spl_token::state::Mint::LEN];
    spl_token::state::Mint::pack(
        spl_token::state::Mint {
            mint_authority: solana_sdk::program_option::COption::Some(authority),
            supply: 0,
            decimals: 6,
            is_initialized: true,
            freeze_authority: solana_sdk::program_option::COption::None,
        },
        &mut d,
    )
    .unwrap();
    d
}

/// A v5 StakePool for `w`'s market, crafted at the exact layout (state.rs const asserts:
/// slab@8, vault@136, percolator_program@224, pool_mode@280, _reserved@320, risk_mode@408, 480 B).
fn craft_pool(w: &mut P3, risk_mode: u8, cooldown_slots: u64) -> Pool {
    w.env.svm.add_program(STAKE_PID, &stake_so());
    let market = w.env.market;
    let (pda, pool_bump) = Pubkey::find_program_address(&[b"stake_pool", market.as_ref()], &STAKE_PID);
    let (vault_auth, va_bump) = Pubkey::find_program_address(&[b"vault_auth", pda.as_ref()], &STAKE_PID);
    let vault = w.env.token_account_for_mint(w.env.mint, vault_auth, 0);
    let lp_mint = Pubkey::new_unique();
    w.env.svm.set_account(lp_mint, Account { lamports: 1_000_000_000, data: sm_mint_data(vault_auth), owner: spl_token::ID, executable: false, rent_epoch: 0 }).unwrap();
    let mut d = vec![0u8; 480];
    d[0] = 1;
    d[1] = pool_bump;
    d[2] = va_bump;
    d[8..40].copy_from_slice(market.as_ref());
    d[40..72].copy_from_slice(w.env.admin.pubkey().as_ref());
    d[72..104].copy_from_slice(w.env.mint.as_ref());
    d[104..136].copy_from_slice(lp_mint.as_ref());
    d[136..168].copy_from_slice(vault.as_ref());
    d[184..192].copy_from_slice(&cooldown_slots.to_le_bytes());
    d[224..256].copy_from_slice(w.env.program_id.as_ref());
    d[320..328].copy_from_slice(b"SPOOL_V1");
    d[328] = 5;
    d[408] = risk_mode;
    d[409] = if risk_mode == 1 { CONSENT } else { 0 };
    let target: u16 = if risk_mode == 1 { 5_000 } else { 0 };
    d[410..412].copy_from_slice(&target.to_le_bytes());
    d[412..414].copy_from_slice(&3_000u16.to_le_bytes());
    d[414..416].copy_from_slice(&500u16.to_le_bytes());
    d[440..448].copy_from_slice(&150u64.to_le_bytes());
    w.env.svm.set_account(pda, Account { lamports: 1_000_000_000, data: d, owner: STAKE_PID, executable: false, rent_epoch: 0 }).unwrap();
    Pool { pda, vault_auth, vault, lp_mint }
}

fn pool_u64(w: &P3, p: &Pool, off: usize) -> u64 {
    u64::from_le_bytes(w.env.svm.get_account(&p.pda).unwrap().data[off..off + 8].try_into().unwrap())
}

fn stake_send(w: &mut P3, data: Vec<u8>, metas: Vec<AccountMeta>, signers: &[&Keypair]) -> Result<u64, String> {
    w.env.svm.expire_blockhash();
    let ix = Instruction { program_id: STAKE_PID, accounts: metas, data };
    send_raw_tx(&mut w.env.svm, &w.env.payer.insecure_clone(), ix, signers)
}

/// Bind (19) then burn the asset admin (21): the secure-bind sequence, after which no admin key
/// can rotate the insurance authority off the pool.
fn bind_and_burn(w: &mut P3, p: &Pool) {
    let admin = w.env.admin.insecure_clone();
    let (m, pid) = (w.env.market, w.env.program_id);
    stake_send(w, vec![19], vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(p.pda, false), AccountMeta::new_readonly(p.vault_auth, false), AccountMeta::new(m, false), AccountMeta::new_readonly(pid, false)], &[&admin]).expect("stake 19 bind");
    stake_send(w, vec![21], vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(p.pda, false), AccountMeta::new_readonly(p.vault_auth, false), AccountMeta::new(m, false), AccountMeta::new_readonly(pid, false)], &[&admin]).expect("stake 21 burn");
}

struct Staker {
    k: Keypair,
    ata: Pubkey,
    lp_ata: Pubkey,
}

fn staker(w: &mut P3, p: &Pool, amount: u64) -> Staker {
    let k = Keypair::new();
    w.env.ensure_signer_account(k.pubkey());
    let ata = w.token(k.pubkey(), amount);
    let lp_ata = w.env.token_account_for_mint(p.lp_mint, k.pubkey(), 0);
    Staker { k, ata, lp_ata }
}

/// `consent = Some(version)` signs the crafted pool's parameters (target 5,000, buffer 3,000,
/// hysteresis 500; S-5); `stake_deposit_consent` signs arbitrary ones.
fn stake_deposit(w: &mut P3, p: &Pool, s: &Staker, amount: u64, consent: Option<u8>) -> Result<u64, String> {
    stake_deposit_consent(w, p, s, amount, consent.map(|v| (v, 5_000, 3_000, 500)))
}

fn stake_deposit_consent(w: &mut P3, p: &Pool, s: &Staker, amount: u64, consent: Option<(u8, u16, u16, u16)>) -> Result<u64, String> {
    let mut data = vec![1u8];
    data.extend_from_slice(&amount.to_le_bytes());
    if let Some((v, t, b, h)) = consent {
        data.push(v);
        data.extend_from_slice(&t.to_le_bytes());
        data.extend_from_slice(&b.to_le_bytes());
        data.extend_from_slice(&h.to_le_bytes());
    }
    let dep = Pubkey::find_program_address(&[b"stake_deposit", p.pda.as_ref(), s.k.pubkey().as_ref()], &STAKE_PID).0;
    let (m, pid) = (w.env.market, w.env.program_id);
    let units = units_pda(w);
    let metas = vec![
        AccountMeta::new(s.k.pubkey(), true),
        AccountMeta::new(p.pda, false),
        AccountMeta::new(s.ata, false),
        AccountMeta::new(p.vault, false),
        AccountMeta::new(p.lp_mint, false),
        AccountMeta::new(s.lp_ata, false),
        AccountMeta::new_readonly(p.vault_auth, false),
        AccountMeta::new(dep, false),
        AccountMeta::new_readonly(spl_token::ID, false),
        AccountMeta::new_readonly(solana_sdk::sysvar::clock::ID, false),
        AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
        AccountMeta::new(m, false),
        AccountMeta::new(units, false),
        AccountMeta::new_readonly(pid, false),
    ];
    let k = s.k.insecure_clone();
    stake_send(w, data, metas, &[&k])
}

fn stake_withdraw(w: &mut P3, p: &Pool, s: &Staker, lp: u64) -> Result<u64, String> {
    let mut data = vec![2u8];
    data.extend_from_slice(&lp.to_le_bytes());
    let dep = Pubkey::find_program_address(&[b"stake_deposit", p.pda.as_ref(), s.k.pubkey().as_ref()], &STAKE_PID).0;
    let (m, pid) = (w.env.market, w.env.program_id);
    let units = units_pda(w);
    let metas = vec![
        AccountMeta::new(s.k.pubkey(), true),
        AccountMeta::new(p.pda, false),
        AccountMeta::new(s.lp_ata, false),
        AccountMeta::new(p.lp_mint, false),
        AccountMeta::new(p.vault, false),
        AccountMeta::new(s.ata, false),
        AccountMeta::new_readonly(p.vault_auth, false),
        AccountMeta::new(dep, false),
        AccountMeta::new_readonly(spl_token::ID, false),
        AccountMeta::new_readonly(solana_sdk::sysvar::clock::ID, false),
        AccountMeta::new(m, false),
        AccountMeta::new(units, false),
        AccountMeta::new_readonly(pid, false),
        AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
    ];
    let k = s.k.insecure_clone();
    stake_send(w, data, metas, &[&k])
}

fn stake_sync(w: &mut P3, p: &Pool) -> Result<u64, String> {
    let caller = Keypair::new();
    w.env.ensure_signer_account(caller.pubkey());
    let (m, pid, wv, wva) = (w.env.market, w.env.program_id, w.env.vault, w.env.vault_authority);
    let units = units_pda(w);
    let metas = vec![
        AccountMeta::new(caller.pubkey(), true),
        AccountMeta::new(p.pda, false),
        AccountMeta::new(p.vault, false),
        AccountMeta::new_readonly(p.vault_auth, false),
        AccountMeta::new(m, false),
        AccountMeta::new(wv, false),
        AccountMeta::new_readonly(wva, false),
        AccountMeta::new(units, false),
        AccountMeta::new_readonly(spl_token::ID, false),
        AccountMeta::new_readonly(pid, false),
        AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
    ];
    stake_send(w, vec![31], metas, &[&caller])
}

/// Stake-side valuation from chain state: (liquid, deployed at EXIT, LP supply).
fn pool_view(w: &P3, p: &Pool) -> (u64, u64, u64) {
    let deposited = pool_u64(w, p, 168);
    let supply = pool_u64(w, p, 176);
    let flushed = pool_u64(w, p, 200);
    let returned = pool_u64(w, p, 208);
    let withdrawn = pool_u64(w, p, 216);
    let fees = pool_u64(w, p, 256);
    let liquid = deposited + returned + fees - withdrawn - flushed;
    let u = units(w).unwrap();
    let deployed = if u.units_total == 0 { 0 } else { (u.units_stake * u.snap_insurance_free_atoms / u.units_total) as u64 };
    (liquid, deployed, supply)
}

fn st_code(r: &Result<u64, String>, c: u32) -> bool {
    r.as_ref().err().map_or(false, |e| code(e) == Some(c))
}

/// XP-1 (I-S1, I-S2, I-S4): consent is enforced on chain, the creator-admin flush is gone, and
/// the permissionless sync deploys toward the target through the units ledger (stake class),
/// never below the liquid buffer; it is rate-limited; a later depositor buys at the entry
/// reading and a leaver redeems at the exit reading from liquidity; the admin can LOWER the
/// target (timelocked) and the next sync RECOVERS the excess through tag 57 (units burned), but
/// cannot RAISE it.
#[test]
fn xprog_consent_sync_recover_and_no_admin_flush() {
    let mut w = P3::new();
    top_up_9(&mut w, 1_000_000, false).expect("creator seed");
    init_units(&mut w).expect("116");
    let p = craft_pool(&mut w, 1, 1);
    bind_and_burn(&mut w, &p);
    let a = staker(&mut w, &p, 4_000_000);
    // I-S2: no consent / stale consent refused; the current version accepted.
    assert!(st_code(&stake_deposit(&mut w, &p, &a, 4_000_000, None), ST_CONSENT_REQUIRED), "deposit without consent");
    assert!(st_code(&stake_deposit(&mut w, &p, &a, 4_000_000, Some(1)), ST_CONSENT_REQUIRED), "stale consent version (v1 text, no G9 disclosure)");
    // S-5: the consent binds the pool's deployment parameters, not just the version.
    for (t, b, h) in [(4_999u16, 3_000u16, 500u16), (5_000, 2_999, 500), (5_000, 3_000, 501)] {
        let r = stake_deposit_consent(&mut w, &p, &a, 4_000_000, Some((CONSENT, t, b, h)));
        assert!(st_code(&r, ST_CONSENT_REQUIRED), "consent to other parameters ({t},{b},{h}) refused: {r:?}");
    }
    stake_deposit(&mut w, &p, &a, 4_000_000, Some(CONSENT)).expect("deposit with consent");
    let lp_a = w.tok(&a.lp_ata);
    assert!(lp_a > 0);
    // I-S1: the creator-admin flush is removed.
    let admin = w.env.admin.insecure_clone();
    let (m, pid, wv) = (w.env.market, w.env.program_id, w.env.vault);
    let mut fd = vec![3u8];
    fd.extend_from_slice(&1_000u64.to_le_bytes());
    let flush = stake_send(&mut w, fd, vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(p.pda, false), AccountMeta::new(p.vault, false), AccountMeta::new_readonly(p.vault_auth, false), AccountMeta::new(m, false), AccountMeta::new(wv, false), AccountMeta::new_readonly(pid, false), AccountMeta::new_readonly(spl_token::ID, false)], &[&admin]);
    assert!(st_code(&flush, ST_DEPRECATED_V5), "admin flush must be gone: {flush:?}");
    // Sync: target 50% of 4M = 2M, buffer ceil(30%) = 1.2M -> top up 2M, minted as STAKE units.
    let u0 = units(&w).unwrap();
    let ins0 = w.env.market_state().1.insurance;
    stake_sync(&mut w, &p).expect("sync top-up");
    let u1 = units(&w).unwrap();
    let ins1 = w.env.market_state().1.insurance;
    assert_eq!(ins1 - ins0, 2_000_000, "deployed exactly to the target");
    assert_eq!(u1.units_stake, 2_000_000 * u0.units_total / u0.snap_insurance_mint_atoms, "stake-class units at the entry price");
    assert_eq!(u1.units_creator, u0.units_creator, "creator units untouched");
    assert_eq!(pool_u64(&w, &p, 200), 2_000_000, "total_flushed records the deployment");
    let (liquid, deployed, _) = pool_view(&w, &p);
    assert!(liquid as u128 * 10_000 >= 3_000 * (liquid + deployed) as u128, "liquid buffer kept: {liquid} vs {deployed}");
    // Rate limit.
    assert!(st_code(&stake_sync(&mut w, &p), ST_SYNC_COOLDOWN), "second sync in the cooldown");
    // A later depositor buys at liquid + deployed(entry) and a leaver is paid from liquidity.
    let b = staker(&mut w, &p, 2_000_000);
    stake_deposit(&mut w, &p, &b, 2_000_000, Some(CONSENT)).expect("B deposit");
    let lp_b = w.tok(&b.lp_ata);
    // Pool value at the entry reading is still exactly 4M over 4M shares (A's genesis carve-out
    // is dead supply): B pays 1 atom per share, never less.
    assert!(lp_b <= 2_000_000 && lp_b + 2 >= 2_000_000, "B priced at the entry reading: {lp_b}");
    let _ = lp_a;
    let s = w.slot() + 3;
    w.env.svm.warp_to_slot(s);
    let before = w.tok(&b.ata);
    stake_withdraw(&mut w, &p, &b, lp_b).expect("B withdraw");
    let got = w.tok(&b.ata) - before;
    assert!(got <= 2_000_000 && got + 2 >= 2_000_000, "B redeems its deposit (no gain, rounding only): {got}");
    // Admin may LOWER the target (timelocked by the cooldown); may NOT raise it.
    let raise = stake_send(&mut w, { let mut d = vec![32u8]; d.extend_from_slice(&6_000u16.to_le_bytes()); d }, vec![AccountMeta::new_readonly(admin.pubkey(), true), AccountMeta::new(p.pda, false)], &[&admin]);
    assert!(st_code(&raise, ST_NOT_PROTOCOL_AUTHORITY), "admin raise refused: {raise:?}");
    stake_send(&mut w, { let mut d = vec![32u8]; d.extend_from_slice(&2_000u16.to_le_bytes()); d }, vec![AccountMeta::new_readonly(admin.pubkey(), true), AccountMeta::new(p.pda, false)], &[&admin]).expect("admin lowers");
    // S-6: the timelock is max(pool cooldown = 1 slot, 216,000 slots), not the pool cooldown.
    let s = w.slot() + 200;
    w.env.svm.warp_to_slot(s);
    let payer = w.env.payer.pubkey();
    let early = stake_send(&mut w, vec![33], vec![AccountMeta::new_readonly(payer, true), AccountMeta::new(p.pda, false), AccountMeta::new_readonly(solana_sdk::sysvar::clock::ID, false)], &[]);
    assert!(st_code(&early, ST_NO_PENDING_TARGET), "commit before the 216,000-slot floor refused: {early:?}");
    let s = w.slot() + 216_000;
    w.env.svm.warp_to_slot(s);
    w.env.push_auth_mark_for_asset_as_admin(0, s, PRICE);
    stake_send(&mut w, vec![33], vec![AccountMeta::new_readonly(payer, true), AccountMeta::new(p.pda, false), AccountMeta::new_readonly(solana_sdk::sysvar::clock::ID, false)], &[]).expect("commit");
    let u2 = units(&w).unwrap();
    let vault0 = w.tok(&p.vault);
    let r = stake_sync(&mut w, &p);
    eprintln!("XP-1 recover sync -> {:?}", r.as_ref().map_err(|e| code(e)));
    r.expect("sync recovery");
    let u3 = units(&w).unwrap();
    let recovered = w.tok(&p.vault) - vault0;
    assert!(recovered > 0, "vacuity: something recovered");
    assert!(u3.units_stake < u2.units_stake && u3.units_creator == u2.units_creator, "only stake units burned");
    assert_eq!(pool_u64(&w, &p, 208) as u128, recovered as u128, "total_returned records it");
}

/// XP-2 (I-S3, the point of item 6): a REAL insurance loss (the G9 backstop lends asset-0
/// insurance to the exhausted vault LP) lands on every unit pro rata: the two stakers lose the
/// same fraction of their stake, and the stake class and the creator class lose the same
/// fraction of their insurance value. A staker can still exit from liquidity.
#[test]
fn xprog_insurance_loss_spreads_pro_rata_over_stakers_and_classes() {
    // v2.2 combined release: the stake deployment (tag 31 sync) is made on the healthy book and the
    // vault LP is driven underwater AFTER it. With #277 the insurance withdraw capacity (the sync
    // reading) reserves the hidden loss of a stale K/F cohort, so a sync inside an already
    // underwater, stale market refuses with 44 InsuranceReadingsDiverged (conservative by design).
    let (d0_, d1_, pushes) = G9W.with(|c| c.get());
    let (mut w, _s, (_tk, tp_xp2)) = underwater_world(d0_, d1_, 1_000_000, 0);
    top_up_9(&mut w, 2_000_000, false).expect("creator seed");
    init_units(&mut w).expect("116");
    let p = craft_pool(&mut w, 1, 1);
    bind_and_burn(&mut w, &p);
    let a = staker(&mut w, &p, 6_000_000);
    let b = staker(&mut w, &p, 3_000_000);
    stake_deposit(&mut w, &p, &a, 6_000_000, Some(CONSENT)).expect("A");
    stake_deposit(&mut w, &p, &b, 3_000_000, Some(CONSENT)).expect("B");
    let r = stake_sync(&mut w, &p);
    eprintln!("XP-2 sync -> {:?}", r.as_ref().map_err(|e| code(e)));
    r.expect("deploy");
    init_units(&mut w).expect("refresh");
    // now the book goes underwater (the same 8 x +24% walk `underwater_world` applies)
    MARK.with(|c| c.set(PRICE));
    for _ in 0..pushes {
        let m = MARK.with(|c| c.get()) * 124 / 100;
        MARK.with(|c| c.set(m));
        w.push(m);
        w.catch_up(&[tp_xp2], 30);
    }
    let (l0, d0, sup0) = pool_view(&w, &p);
    let u0 = units(&w).unwrap();
    let (lp_a, lp_b) = (w.tok(&a.lp_ata) as u128, w.tok(&b.lp_ata) as u128);
    let val = |l: u64, d: u64, sup: u64, lp: u128| lp * (l + d) as u128 / sup as u128;
    let (va0, vb0) = (val(l0, d0, sup0, lp_a), val(l0, d0, sup0, lp_b));
    let creator0 = u0.units_creator * u0.snap_insurance_free_atoms / u0.units_total;
    // The loss: G9 lends insurance to the exhausted vault LP.
    g9(&mut w, &[tp_xp2]).expect("G9");
    let b_moved = backstop_st(&w) as u128;
    assert!(b_moved > 0);
    init_units(&mut w).expect("refresh");
    let (l1, d1, sup1) = pool_view(&w, &p);
    let u1 = units(&w).unwrap();
    let (va1, vb1) = (val(l1, d1, sup1, lp_a), val(l1, d1, sup1, lp_b));
    let creator1 = u1.units_creator * u1.snap_insurance_free_atoms / u1.units_total;
    eprintln!("XP-2: moved {b_moved} | A {va0}->{va1} B {vb0}->{vb1} | creator {creator0}->{creator1} | deployed {d0}->{d1}");
    assert!(va1 < va0 && vb1 < vb0 && creator1 < creator0, "everyone with units absorbs it");
    // Same fraction for the two stakers (cross-multiplied, rounding tolerance).
    assert!((va1 * vb0).abs_diff(vb1 * va0) <= va0 + vb0, "stakers pro rata: A {va1}/{va0} B {vb1}/{vb0}");
    // Same fraction for the stake class (its deployed value) and the creator class.
    assert!((d1 as u128 * creator0).abs_diff(creator1 * d0 as u128) <= creator0 + d0 as u128, "classes pro rata");
    // The total loss across both classes is the moved amount (at the free reading).
    let loss = (d0 as u128 - d1 as u128) + (creator0 - creator1);
    assert!(loss.abs_diff(b_moved) <= 4, "loss {loss} vs moved {b_moved}"); // combined release: 3 atoms of unit-rounding at the refreshed reading (was 2)
    // A withdrawal is paid from liquidity at the post-loss exit value.
    let s = w.slot() + 3;
    w.env.svm.warp_to_slot(s);
    let before = w.tok(&b.ata);
    let lp_b64 = lp_b as u64;
    stake_withdraw(&mut w, &p, &b, lp_b64).expect("B exits from liquidity");
    let got = (w.tok(&b.ata) - before) as u128;
    assert!(got <= vb1 + 1 && got + 2 >= vb1, "B paid its post-loss value {vb1}, got {got}");
    // A cannot pull more than the liquid value (the deployed part waits for a healthy sync).
    let lp_a64 = lp_a as u64;
    let too_much = stake_withdraw(&mut w, &p, &a, lp_a64);
    let (l2, _, _) = pool_view(&w, &p);
    if va1 > l2 as u128 {
        assert!(st_code(&too_much, ST_LIQUIDITY_BUFFER), "beyond liquidity: {too_much:?}");
    }
}

/// XP-3: the 16% insurance fee leg (tag 87) is paid to FIRST_LOSS pools only; a FEE_ONLY pool
/// (no deployment, no risk) is refused.
#[test]
fn xprog_fee_leg_refuses_fee_only_pool() {
    let mut w = P3::new();
    let p = craft_pool(&mut w, 2, 1);
    let admin = w.env.admin.insecure_clone();
    let (m, pid) = (w.env.market, w.env.program_id);
    stake_send(&mut w, vec![19], vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(p.pda, false), AccountMeta::new_readonly(p.vault_auth, false), AccountMeta::new(m, false), AccountMeta::new_readonly(pid, false)], &[&admin]).expect("bind");
    let payer = w.env.payer.pubkey();
    let (wv, wva) = (w.env.vault, w.env.vault_authority);
    let r = w.send_raw(vec![87], vec![AccountMeta::new(payer, true), AccountMeta::new(m, false), AccountMeta::new_readonly(p.pda, false), AccountMeta::new(p.vault, false), AccountMeta::new(wv, false), AccountMeta::new_readonly(wva, false), AccountMeta::new_readonly(spl_token::ID, false)], &[]);
    let want = percolator_prog::error::PercolatorError::StakePoolModeMismatch as u32;
    assert!(r.as_ref().err().map_or(false, |e| code(e) == Some(want)), "fee-only pool must be refused the fee leg: {r:?}");
}

/// Tag 101 with the units ledger appended (after [11] system program).
fn settle_resolved_units(w: &mut P3, junior_owner: Pubkey, topup: u8) -> Result<u64, String> {
    let dest = w.token(junior_owner, 0);
    let payer = w.env.payer.pubkey();
    let metas = vec![
        AccountMeta::new(payer, true),
        AccountMeta::new(w.env.market, false),
        AccountMeta::new_readonly(w.registry, false),
        AccountMeta::new(w.state_pda, false),
        AccountMeta::new(w.lp, false),
        AccountMeta::new(w.ledger0, false),
        AccountMeta::new_readonly(w.ledger1, false),
        AccountMeta::new(dest, false),
        AccountMeta::new(w.env.vault, false),
        AccountMeta::new_readonly(w.env.vault_authority, false),
        AccountMeta::new_readonly(spl_token::ID, false),
        AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
        AccountMeta::new(units_pda(w), false),
    ];
    w.send_raw(raw(101, &[topup]), metas, &[])
}

/// G9-4 (I-S6 in Resolved): the settled vault LP's payouts repay the backstop FIRST, into
/// asset-0 insurance (where unit holders withdraw it through tag 41); a progress-only call never
/// writes anything off early; both ledgers keep the same receivable; tokens are conserved.
#[test]
fn g9_resolved_settle_repays_backstop_first() {
    let (mut w, _s, (t, tp)) = g9_world();
    seed_units(&mut w, 20_000_000);
    g9(&mut w, &[tp]).expect("draw");
    let b0 = backstop_st(&w) as u128;
    assert!(b0 > 0);
    // The market falls back (the short LP recovers) and the trader closes in Live: the LP ends
    // with realised profit that is NOT restored in Live (no tag 111 mode 1) before resolution.
    for _ in 0..8 {
        let m = MARK.with(|c| c.get()) * 80 / 100;
        MARK.with(|c| c.set(m.max(PRICE / 4)));
        w.push(m.max(PRICE / 4));
        let lp = w.lp;
        w.catch_up(&[tp, lp], 30);
    }
    for _ in 0..8 {
        let pos = w.pos(tp);
        if pos == 0 { break; }
        let _ = w.trade_vs_lp(&t, tp, -pos);
        let lp = w.lp;
        w.catch_up(&[tp, lp], 5);
    }
    let l = w.lp_state();
    eprintln!("G9-4: LP before resolve cap {} pnl {}", l.capital, l.pnl);
    w.env.resolve();
    assert_eq!(w.env.market_state().1.mode, percolator::MarketModeV16::Resolved);
    let ins0 = w.env.market_state().1.insurance;
    let jo = w.env.admin.pubkey();
    for i in 0..40 {
        let l = w.env.portfolio_state(w.lp);
        if i > 0 && l.capital == 0 && l.pnl == 0 && l.legs.iter().all(|x| !x.active) { break; }
        let topup = 0;
        let r = settle_resolved_units(&mut w, jo, topup);
        let u = units(&w).unwrap();
        eprintln!("G9-4: 101({topup}) -> {:?} | backstop {} receivable {}", r.as_ref().map_err(|e| code(e)), backstop_st(&w), u.backstop_receivable_atoms);
        assert_eq!(u.backstop_receivable_atoms, backstop_st(&w) as u128, "mirror kept in step");
        let s = w.slot() + 50;
        w.env.svm.warp_to_slot(s);
    }
    let b1 = backstop_st(&w) as u128;
    let repaid = w.env.market_state().1.insurance.saturating_sub(ins0);
    eprintln!("G9-4: b0 {b0} -> {b1}, insurance +{repaid}");
    assert_eq!(repaid, b0 - b1, "insurance rises by exactly the repayment");
    assert!(repaid > 0, "vacuity: the recovered vault LP repaid part of the backstop");
    conserved(&w, "after resolved settle");
}

// ═══════════ Security review v22 Wave D (2026-10-05) BLOCK fixes: regressions ═══════════
//
// The reviewer's adversarial tests (`~/wt-sec-v22d/prog/tests/sec_v22d_adv.rs`, GREEN = exploit
// worked) ported here with the assertions FLIPPED to the fixed behaviour. Each carries an in-test
// control showing the refusal is the fix (not a broken setup).

/// SEC-D2 regression (W-1 / S-1): the dust-`U` ledger (`U = 1` against a 3,000,000 fund). (a) a
/// top-up that would mint ZERO units is refused and moves nothing; (b) the stake sync that would
/// deploy 2,000,000 for zero stake units is refused (the wrapper refuses the mint; stake would
/// also refuse the count) and the stakers' pool value is untouched. Control: on the honest ledger
/// (`U = I`) the same top-up and sync succeed.
#[test]
fn sec_d2_zero_mint_donation_refused() {
    let mut w = P3::new();
    top_up_9(&mut w, 3_000_000, false).expect("creator seed");
    init_units(&mut w).expect("116");
    // Control first, on the honest ledger: a 500,000 top-up mints units.
    let c0 = units(&w).unwrap();
    top_up_9(&mut w, 500_000, true).expect("control: honest top-up");
    let c1 = units(&w).unwrap();
    assert!(c1.units_total > c0.units_total, "control: units minted");
    // The dust state.
    set_units(&mut w, |u| {
        u.units_total = 1;
        u.units_creator = 1;
        u.units_stake = 0;
    });
    init_units(&mut w).expect("116 refresh");
    let u0 = units(&w).unwrap();
    let ins0 = w.env.market_state().1.insurance;
    let r = top_up_9(&mut w, 500_000, true);
    eprintln!("SEC-D2a top-up 500,000 on U=1/I={} -> {:?}", u0.snap_insurance_mint_atoms, r.as_ref().map_err(|e| code(e)));
    assert!(has(&r, INS_REFUSED), "W-1: a zero-unit top-up is refused: {r:?}");
    let e = r.unwrap_err();
    assert!(e.contains("p4_ins_units_mint_refused"), "refused by the mint check, not something else");
    assert_eq!(w.env.market_state().1.insurance, ins0, "nothing moved");
    assert_eq!(units(&w).unwrap().units_total, 1);
    // (b) the stake pool.
    let p = craft_pool(&mut w, 1, 1);
    bind_and_burn(&mut w, &p);
    let a = staker(&mut w, &p, 4_000_000);
    stake_deposit(&mut w, &p, &a, 4_000_000, Some(CONSENT)).expect("deposit with consent");
    let (l0, d0, s0) = pool_view(&w, &p);
    let r = stake_sync(&mut w, &p);
    eprintln!("SEC-D2b sync -> {:?}", r.as_ref().map_err(|e| code(e)));
    assert!(r.is_err(), "S-1: the zero-unit deployment is refused: {r:?}");
    let (l1, d1, s1) = pool_view(&w, &p);
    assert_eq!((l1, d1, s1), (l0, d0, s0), "stakers' pool untouched");
    assert_eq!(w.env.market_state().1.insurance, ins0, "no insurance moved");
}

/// SEC-D2 (b) alone, for the two-sided control (S-1 + W-1): the dust-`U` ledger, then the sync.
/// Stake computes the expected units (0) before the CPI and refuses (45); with stake's S-1 check
/// MUTATED OUT, the wrapper's own W-1 mint check refuses inside the CPI (116), so each side holds
/// on its own. `SEC_D2B_EXPECT` (env) names the code a run expects (default 45).
#[test]
fn sec_d2b_stake_sync_zero_unit_deployment_refused() {
    let mut w = P3::new();
    top_up_9(&mut w, 3_000_000, false).expect("creator seed");
    init_units(&mut w).expect("116");
    set_units(&mut w, |u| {
        u.units_total = 1;
        u.units_creator = 1;
        u.units_stake = 0;
    });
    let p = craft_pool(&mut w, 1, 1);
    bind_and_burn(&mut w, &p);
    let a = staker(&mut w, &p, 4_000_000);
    stake_deposit(&mut w, &p, &a, 4_000_000, Some(CONSENT)).expect("deposit with consent");
    let (l0, d0, s0) = pool_view(&w, &p);
    let ins0 = w.env.market_state().1.insurance;
    let r = stake_sync(&mut w, &p);
    let c = r.as_ref().err().and_then(|e| code(e));
    eprintln!("SEC-D2b sync -> {c:?}");
    let want: u32 = std::env::var("SEC_D2B_EXPECT").ok().and_then(|v| v.parse().ok()).unwrap_or(ST_UNITS_MISMATCH);
    assert_eq!(c, Some(want), "zero-unit deployment refused with {want}: {r:?}");
    assert_eq!(pool_view(&w, &p), (l0, d0, s0), "pool untouched");
    assert_eq!(w.env.market_state().1.insurance, ins0);
}

/// W-1 genesis minimum: tag 116 refuses a dust genesis (0 < I < 1e6); an empty fund is allowed
/// and its first top-up must itself reach the minimum. Control: a 1e6 genesis succeeds.
#[test]
fn w1_units_genesis_minimum() {
    let mut w = P3::new();
    top_up_9(&mut w, 999_999, false).expect("dust seed");
    let r = init_units(&mut w);
    assert!(has(&r, INS_REFUSED), "dust genesis refused: {r:?}");
    let mut w = P3::new();
    init_units(&mut w).expect("empty-fund genesis");
    assert_eq!(units(&w).unwrap().units_total, 0);
    let r = top_up_9(&mut w, 999_999, true);
    assert!(has(&r, INS_REFUSED), "first top-up below the minimum refused: {r:?}");
    top_up_9(&mut w, 1_000_000, true).expect("control: genesis top-up at the minimum");
    assert_eq!(units(&w).unwrap().units_total, 1_000_000);
    let mut w = P3::new();
    top_up_9(&mut w, 1_000_000, false).expect("seed");
    init_units(&mut w).expect("control: 1e6 genesis");
}

/// SEC-D4 regression (W-5 / S-3): with a receivable outstanding (mint reading > free reading), a
/// deposit into a pool with deployed units and the sync are refused (stake 44), so no newcomer is
/// taxed at the spread. Control: the same deposit succeeds once the readings agree.
#[test]
fn sec_d4_deposit_and_sync_refused_while_readings_diverge() {
    let mut w = P3::new();
    top_up_9(&mut w, 1_000_000, false).expect("creator seed");
    init_units(&mut w).expect("116");
    let p = craft_pool(&mut w, 1, 1);
    bind_and_burn(&mut w, &p);
    let a = staker(&mut w, &p, 4_000_000);
    stake_deposit(&mut w, &p, &a, 4_000_000, Some(CONSENT)).expect("A");
    stake_sync(&mut w, &p).expect("sync deploys 2M");
    set_units(&mut w, |u| u.backstop_receivable_atoms = 3_000_000);
    init_units(&mut w).expect("refresh");
    let u = units(&w).unwrap();
    assert!(u.snap_insurance_mint_atoms > u.snap_insurance_free_atoms, "vacuity: readings diverge");
    let b = staker(&mut w, &p, 2_000_000);
    let r = stake_deposit(&mut w, &p, &b, 2_000_000, Some(CONSENT));
    assert!(st_code(&r, ST_READINGS_DIVERGED), "W-5: deposit at the spread refused: {r:?}");
    assert_eq!(w.tok(&b.ata), 2_000_000, "B keeps its tokens");
    let s = w.slot() + 200;
    w.env.svm.warp_to_slot(s);
    w.env.push_auth_mark_for_asset_as_admin(0, s, PRICE);
    // Control: readings agree again -> the deposit goes through.
    set_units(&mut w, |u| u.backstop_receivable_atoms = 0);
    init_units(&mut w).expect("refresh");
    stake_deposit(&mut w, &p, &b, 2_000_000, Some(CONSENT)).expect("control: deposit once the readings agree");
}

/// SEC-D4 / W-8 sync side: the sync (top-up or recovery) is refused while the readings diverge.
/// Control: the same pool syncs once they agree.
#[test]
fn w5_sync_refused_while_readings_diverge() {
    let mut w = P3::new();
    top_up_9(&mut w, 1_000_000, false).expect("creator seed");
    init_units(&mut w).expect("116");
    let p = craft_pool(&mut w, 1, 1);
    bind_and_burn(&mut w, &p);
    let a = staker(&mut w, &p, 4_000_000);
    stake_deposit(&mut w, &p, &a, 4_000_000, Some(CONSENT)).expect("A");
    set_units(&mut w, |u| u.backstop_receivable_atoms = 500_000);
    let r = stake_sync(&mut w, &p);
    assert!(st_code(&r, ST_READINGS_DIVERGED), "top-up at the spread refused: {r:?}");
    set_units(&mut w, |u| u.backstop_receivable_atoms = 0);
    stake_sync(&mut w, &p).expect("control: sync once the readings agree");
}

/// SEC-D5 (S-2): stake v5 ships under the FRESH v2.1 id A6DVNubv, never as an in-place upgrade
/// of VmpVUArR, so the 72 live v4 pools keep their own (v4) program. A v4-shaped account under
/// the v5 program is still refused (fail closed), which is now harmless: no such account exists
/// under the fresh id.
#[test]
fn sec_d5_v5_is_a_fresh_program_not_an_upgrade() {
    assert_ne!(STAKE_PID, solana_sdk::pubkey!("VmpVUArRnVkrjaPXQ2qaqCQa3ZrZFgsz7rjeALitF5w"));
    assert_eq!(STAKE_PID, percolator_prog::constants::STAKE_PROGRAM_ID);
    let mut w = P3::new();
    top_up_9(&mut w, 1_000_000, false).expect("seed");
    init_units(&mut w).expect("116");
    let p = craft_pool(&mut w, 1, 1);
    let mut acct = w.env.svm.get_account(&p.pda).unwrap();
    acct.data.truncate(408);
    acct.data[328] = 4;
    w.env.svm.set_account(p.pda, acct).unwrap();
    let s = staker(&mut w, &p, 0);
    assert!(stake_withdraw(&mut w, &p, &s, 1).is_err(), "a v4 layout under the v5 program fails closed");
}

/// SEC-D7 regression (W-2 (a)): a junior-only vault (no Earn seniors) is never eligible for G9,
/// whatever its deficit: propose and draw are refused and no insurance moves. Control: the
/// seniors world (`g9_draws_after_exhaustion_bounded_pro_rata`) draws.
#[test]
fn sec_d7_junior_only_vault_never_g9() {
    let (mut w, _s) = P3::bound(&[], 1_000_000, 1_000);
    let (t, tp) = w.trader(50_000_000);
    w.trade_vs_lp(&t, tp, 3 * U).unwrap();
    MARK.with(|c| c.set(PRICE));
    for _ in 0..6 {
        let m = MARK.with(|c| c.get()) * 124 / 100;
        MARK.with(|c| c.set(m));
        w.push(m);
        w.catch_up(&[tp], 30);
    }
    seed_units(&mut w, 20_000_000);
    let ins0 = w.env.market_state().1.insurance;
    for mode in [2u8, 0] {
        let r = backstop_111(&mut w, mode, 0, true);
        eprintln!("SEC-D7 111 mode {mode} -> {:?}", r.as_ref().map_err(|e| code(e)));
        assert!(has(&r, INS_REFUSED), "junior-only vault refused: {r:?}");
        assert!(r.unwrap_err().contains("p4_backstop_ineligible"), "refused by the eligibility rule");
    }
    assert_eq!(w.env.market_state().1.insurance, ins0);
    assert_eq!(backstop_st(&w), 0);
}

/// W-2 (b, c): G9 is two-step with an exit window and a per-epoch cap. An immediate draw is
/// refused; a second proposal cannot restart the window; the draw executes after the delay and
/// clears the proposal; a lapsed proposal cannot execute; the per-epoch cap binds.
#[test]
fn w2_g9_two_step_window_and_epoch_cap() {
    use percolator_prog::p4_rescue_ins::{G9_DELAY_SLOTS, G9_EXEC_WINDOW_SLOTS};
    let (mut w, _s, (_tk, tp)) = g9_world();
    seed_units(&mut w, 20_000_000);
    let ins0 = w.env.market_state().1.insurance;
    let r = backstop_111(&mut w, 0, 0, true);
    assert!(has(&r, INS_REFUSED) && r.unwrap_err().contains("p4_backstop_not_executable"), "draw without a proposal refused");
    backstop_111(&mut w, 2, 0, true).expect("propose");
    let pending = units(&w).unwrap().g9_pending_slot;
    assert!(pending > 0, "proposal recorded");
    let r = backstop_111(&mut w, 0, 0, true);
    assert!(has(&r, INS_REFUSED), "immediate draw refused: {r:?}");
    g9_wait(&mut w, &[tp], 10);
    let r = backstop_111(&mut w, 2, 0, true);
    assert!(has(&r, INS_REFUSED), "a second proposal cannot restart the window: {r:?}");
    assert_eq!(units(&w).unwrap().g9_pending_slot, pending);
    assert_eq!(w.env.market_state().1.insurance, ins0, "nothing moved before the delay");
    // Lapse: past the execution window the proposal is dead; a new one can be made.
    g9_wait(&mut w, &[tp], G9_DELAY_SLOTS + G9_EXEC_WINDOW_SLOTS);
    let r = backstop_111(&mut w, 0, 0, true);
    assert!(has(&r, INS_REFUSED), "lapsed proposal cannot execute: {r:?}");
    backstop_111(&mut w, 2, 0, true).expect("re-propose after the lapse");
    // Per-epoch cap: pretend this epoch already lent all but 1,000 atoms of its 20%.
    g9_wait(&mut w, &[tp], G9_DELAY_SLOTS);
    init_units(&mut w).expect("refresh");
    let u = units(&w).unwrap();
    let slot = w.slot();
    let epoch = slot / percolator_prog::p4_rescue_ins::G9_EPOCH_SLOTS;
    let cap = u.snap_insurance_mint_atoms * 2_000 / 10_000;
    set_units(&mut w, |x| {
        x.g9_epoch = epoch;
        x.g9_epoch_drawn_atoms = cap - 1_000;
    });
    backstop_111(&mut w, 0, 0, true).expect("draw after the delay");
    let b = backstop_st(&w) as u128;
    assert!(b > 0 && b <= 1_000, "per-epoch cap binds: moved {b}");
    let u1 = units(&w).unwrap();
    assert_eq!(u1.g9_pending_slot, 0, "proposal consumed");
    assert_eq!(u1.g9_epoch_drawn_atoms, cap - 1_000 + b);
    let r = backstop_111(&mut w, 0, 0, true);
    assert!(has(&r, INS_REFUSED), "no second draw on a consumed proposal: {r:?}");
}

/// SEC-D6 regression (W-9): after G9 the vault LP's fill halt counts the backstop. Even with the
/// senior draw fully restored (outstanding 0), a risk-increasing fill is refused while the
/// backstop is owed. Control: the same fill with the backstop also cleared is not halted by the
/// draw halt.
#[test]
fn sec_d6_fill_halt_counts_the_backstop() {
    let (mut w, _s, (_t, tp)) = g9_world();
    seed_units(&mut w, 20_000_000);
    g9(&mut w, &[tp]).expect("G9 draw");
    let b = backstop_st(&w) as u128;
    assert!(b > 0);
    assert_eq!(halt_mirror(&w), outstanding(&w) + b, "mirror = senior outstanding + backstop");
    let halted = percolator_prog::error::PercolatorError::VaultLpPausedForSeniorDraw as u32;
    // Isolate the backstop term: zero the senior outstanding in BOTH the state and the mirror.
    let set_state_and_mirror = |w: &mut P3, senior: u128, backstop: u64| {
        let mut st = w.env.svm.get_account(&w.state_pda).unwrap();
        st.data[16 + 240..16 + 256].copy_from_slice(&senior.to_le_bytes());
        st.data[16 + 216..16 + 224].copy_from_slice(&backstop.to_le_bytes());
        w.env.svm.set_account(w.state_pda, st).unwrap();
        let mut m = w.env.svm.get_account(&w.env.market).unwrap();
        {
            let (_, mut g) = state::market_view_mut(&mut m.data).unwrap();
            let mut rec = state::asset_vault_lp_draw_from_wrapper_bytes(&g.markets[0].wrapper[..]).unwrap();
            rec.outstanding_mirror_atoms = senior + backstop as u128;
            state::asset_vault_lp_draw_to_wrapper_bytes(&mut g.markets[0].wrapper[..], &rec).unwrap();
        }
        w.env.svm.set_account(w.env.market, m).unwrap();
    };
    // Only the backstop owed (senior draw fully restored): the halt mirror is the backstop.
    set_state_and_mirror(&mut w, 0, b as u64);
    assert_eq!(halt_mirror(&w), b, "mirror = backstop when the seniors are restored");
    let (t2, tp2) = w.trader(50_000_000);
    let r = w.trade_vs_lp(&t2, tp2, U);
    let c = r.as_ref().err().and_then(|e| code(e));
    eprintln!("SEC-D6 risk-increasing fill with only the backstop owed -> {c:?}");
    // In this world the LP floor halt (69, the junior is exhausted) runs before the draw halt
    // (89); either way the LP cannot add risk on lent insurance (the reviewer's probe saw 69).
    assert!(c == Some(halted) || c == Some(69), "W-9: risk-increasing fill refused: {r:?}");
}

/// W-4: the backstop is repayable from a POSITIONED vault LP's free capital (above its initial
/// margin) in Live, not only once it is flat.
#[test]
fn w4_restore_from_positioned_lp() {
    let (mut w, _s, (_t, tp)) = g9_world();
    seed_units(&mut w, 20_000_000);
    g9(&mut w, &[tp]).expect("draw");
    let b0 = backstop_st(&w) as u128;
    // The market falls back part-way; the trader stays OPEN (the LP keeps its leg).
    for _ in 0..4 {
        let m = MARK.with(|c| c.get()) * 80 / 100;
        MARK.with(|c| c.set(m.max(PRICE / 4)));
        w.push(m.max(PRICE / 4));
        let lp = w.lp;
        w.catch_up(&[tp, lp], 30);
    }
    assert_ne!(w.pos(w.lp), 0, "vacuity: the vault LP is positioned");
    // Control: with no free capital (its profit is unconverted PnL, which the engine cannot
    // convert while the LP holds open source-claim exposure) nothing is repayable.
    let none = backstop_111(&mut w, 1, 0, true);
    eprintln!("W-4: restore with no free capital -> {:?}", none.as_ref().map_err(|e| code(e)));
    assert!(has(&none, INS_REFUSED), "nothing repayable without free capital: {none:?}");
    // Free capital arrives while the LP stays positioned (here: the junior adds capital).
    let admin = w.env.admin.insecure_clone();
    let jd = w.junior_deposit(&admin, 3_000_000);
    eprintln!("W-4: junior deposit -> {:?}", jd.as_ref().map_err(|e| code(e)));
    jd.expect("junior capital while positioned");
    let lpk = w.lp;
    let _ = w.crank(lpk);
    let lp = w.lp_state();
    eprintln!("W-4: LP cap {} pnl {} pos {}", lp.capital, lp.pnl, w.pos(w.lp));
    let ins0 = w.env.market_state().1.insurance;
    let vault0 = w.tok(&w.env.vault);
    let r = backstop_111(&mut w, 1, 0, true);
    eprintln!("W-4: restore while positioned -> {:?} | backstop {} -> {}", r.as_ref().map_err(|e| code(e)), b0, backstop_st(&w));
    r.expect("W-4: partial repayment from a positioned LP");
    let repaid = b0 - backstop_st(&w) as u128;
    assert!(repaid > 0, "vacuity: something repaid");
    assert_eq!(w.env.market_state().1.insurance - ins0, repaid, "insurance +repaid");
    assert_eq!(w.tok(&w.env.vault), vault0, "no SPL moved");
    assert_ne!(w.pos(w.lp), 0, "still positioned after the repayment");
    assert_eq!(units(&w).unwrap().backstop_receivable_atoms, backstop_st(&w) as u128);
    assert_eq!(halt_mirror(&w), outstanding(&w) + backstop_st(&w) as u128, "W-9 mirror in step");
    conserved(&w, "after positioned restore");
}

/// Cranks trader and LP until the asset is accrued to the current slot and no account is stale
/// (a crank accrues about one slot per call, so a big warp would leave the book unaccrued).
fn w4_settle(w: &mut P3, tp: Pubkey) {
    let lp = w.lp;
    for _ in 0..4000 {
        let (_c, g) = w.env.market_state();
        let a = &g.assets[0];
        if a.slot_last >= w.slot() && a.stale_account_count_long == 0 && a.stale_account_count_short == 0 {
            return;
        }
        w.env.svm.expire_blockhash();
        let _ = w.crank(tp);
        w.env.svm.expire_blockhash();
        let _ = w.crank(lp);
    }
    panic!("book never became current");
}

/// W-4 residual world: the vault LP is SHORT `size_u` against a long trader, the market falls 1% a
/// step (the trader loses, the LP wins and holds real, settled, source-backed positive PnL), the
/// book is cranked current after every step (ONE slot at a time, so every price move is accrued),
/// the trader stays OPEN, and a backstop of `owed` atoms is outstanding (booked on the state, the
/// halt mirror and the units ledger as G9 books it).
fn w4_profit_world(owed: u64, drops: usize, size_u: i128) -> (P3, Pubkey) {
    let mut w = P3::new();
    w.create_vault();
    let s0 = Keypair::new();
    let s1 = Keypair::new();
    w.earn_deposit_domain(&s0, 1_500_000, false, 0).expect("75 d0");
    w.earn_deposit_domain(&s1, 1_000_000, false, 1).expect("75 d1");
    let admin = w.env.admin.insecure_clone();
    w.init_vault_lp(&admin, 1_000).unwrap();
    let up = w.upgrade.insecure_clone();
    w.set_risk(&up, 0).unwrap();
    w.junior_deposit(&admin, 1_000_000).unwrap();
    let (t, tp) = w.trader(50_000_000);
    w.trade_vs_lp(&t, tp, size_u).unwrap();
    MARK.with(|c| c.set(PRICE));
    for _ in 0..drops {
        let m = MARK.with(|c| c.get()) * 99 / 100;
        MARK.with(|c| c.set(m));
        w.push(m);
        w4_settle(&mut w, tp);
    }
    seed_units(&mut w, 20_000_000);
    {
        let mut st = w.env.svm.get_account(&w.state_pda).unwrap();
        st.data[16 + 216..16 + 224].copy_from_slice(&owed.to_le_bytes());
        w.env.svm.set_account(w.state_pda, st).unwrap();
        let mut m = w.env.svm.get_account(&w.env.market).unwrap();
        {
            let (_, mut g) = state::market_view_mut(&mut m.data).unwrap();
            let mut rec = state::asset_vault_lp_draw_from_wrapper_bytes(&g.markets[0].wrapper[..]).unwrap();
            rec.outstanding_mirror_atoms = owed as u128;
            state::asset_vault_lp_draw_to_wrapper_bytes(&mut g.markets[0].wrapper[..], &rec).unwrap();
        }
        w.env.svm.set_account(w.env.market, m).unwrap();
    }
    set_units(&mut w, |u| u.backstop_receivable_atoms = owed as u128);
    (w, tp)
}

struct W4Obs {
    repaid: u128,
    ins: u128,
    pnl0: i128,
    pnl1: i128,
    cap0: u128,
    cap1: u128,
    equity1: i128,
    im1: u128,
    c_tot0: u128,
    c_tot1: u128,
}

/// Runs one restore call (`mode`, `max_amount`) on `w` and observes it.
fn w4_restore(w: &mut P3, mode: u8, max_amount: u128, owed: u64) -> (Result<u64, String>, W4Obs) {
    let lp0 = w.lp_state();
    let g0 = w.env.market_state().1;
    let vault0 = w.tok(&w.env.vault);
    let r = backstop_111(w, mode, max_amount, true);
    let lp1 = w.lp_state();
    let g1 = w.env.market_state().1;
    if r.is_ok() {
        assert_eq!(w.tok(&w.env.vault), vault0, "no SPL moved");
        assert_eq!(units(w).unwrap().backstop_receivable_atoms, backstop_st(w) as u128);
        assert_eq!(halt_mirror(w), outstanding(w) + backstop_st(w) as u128, "W-9 mirror in step");
        conserved(w, "after restore");
    }
    let repaid = owed as u128 - backstop_st(w) as u128;
    let obs = W4Obs {
        repaid,
        ins: g1.insurance - g0.insurance,
        pnl0: lp0.pnl,
        pnl1: lp1.pnl,
        cap0: lp0.capital,
        cap1: lp1.capital,
        equity1: lp1.health_cert.certified_equity,
        im1: lp1.health_cert.certified_initial_req,
        c_tot0: g0.c_tot,
        c_tot1: g1.c_tot,
    };
    (r, obs)
}

/// W-4 residual, END TO END (security review W4-3). The vault LP is positioned (the trader is
/// open), holds settled source-backed PnL, and the book is current: mode 3 repays FROM PNL FIRST.
/// Asserts `from_pnl > 0`, conservation (insurance +repaid, vault tokens unchanged, c_tot falls by
/// exactly the capital taken), the LP never rises in capital, and the 1.1x IM floor (R-6).
/// `max_amount` below the PnL available takes the whole repayment from PnL with capital untouched.
/// Control: mode 1 in the same world cannot take from PnL (it repays from capital only).
#[test]
fn w4_pnl_restore_end_to_end_pnl_first() {
    let owed = 1_300_000u64;
    let size = U * 3 / 10;
    // Mode 1 control.
    let (mut c, _) = w4_profit_world(owed, 4, size);
    let pnl_before = c.lp_state().pnl;
    assert!(pnl_before > 0, "vacuity: the LP holds real positive PnL ({pnl_before})");
    let (r1, o1) = w4_restore(&mut c, 1, 0, owed);
    r1.expect("mode 1");
    assert_eq!(o1.cap0 - o1.cap1, o1.repaid, "mode 1 repays from capital only");
    // Mode 3, uncapped.
    let (mut w, _tp) = w4_profit_world(owed, 4, size);
    assert_ne!(w.pos(w.lp), 0, "vacuity: the vault LP is positioned");
    let (r3, o3) = w4_restore(&mut w, 3, 0, owed);
    r3.expect("mode 3");
    assert!(o3.repaid > 0 && o3.ins == o3.repaid, "insurance +repaid exactly");
    let from_cap = o3.cap0 - o3.cap1;
    let from_pnl = o3.repaid - from_cap;
    eprintln!("W-4 e2e: repaid {} from_pnl {} from_cap {} pnl {}->{}", o3.repaid, from_pnl, from_cap, o3.pnl0, o3.pnl1);
    assert!(from_pnl > 0, "FROM PNL FIRST: from_pnl must be > 0");
    assert!(o3.pnl1 < o3.pnl0, "the LP's profit paid it");
    assert_eq!(o3.c_tot0 - o3.c_tot1, from_cap, "c_tot falls by exactly the capital taken");
    assert!(o3.cap1 <= o3.cap0, "capital never rises");
    assert_ne!(w.pos(w.lp), 0, "still positioned");
    let floor = o3.im1 + (o3.im1 * 1_000).div_ceil(10_000);
    assert!(o3.equity1 >= 0 && o3.equity1 as u128 >= floor, "1.1x IM floor: equity {} floor {}", o3.equity1, floor);
    assert_eq!(o3.repaid, o1.repaid, "same total as mode 1 (both end at the same equity floor)");
    // Mode 3, capped below the PnL available: the whole repayment is PnL, capital untouched.
    let (mut p, _) = w4_profit_world(owed, 4, size);
    let (rp, op) = w4_restore(&mut p, 3, 5_000, owed);
    rp.expect("mode 3 capped");
    assert_eq!(op.repaid, 5_000);
    assert_eq!(op.cap0, op.cap1, "capital untouched");
    assert!(op.pnl1 < op.pnl0, "all of it from PnL");
}

/// W-4 negative control for the refusal case: a REAL positive PnL in a genuinely loss-stale asset
/// (the book is accrued forward and NOT cranked). The engine's favorable-action gate is closed,
/// mode 3 takes NOTHING from PnL (the LP's PnL is unchanged) and repays from capital like mode 1.
/// The same world, cranked current, takes from PnL (previous test), so the gate is what decides.
#[test]
fn w4_pnl_restore_refused_by_a_loss_stale_asset() {
    let owed = 1_300_000u64;
    let (mut w, tp) = w4_profit_world(owed, 4, U * 3 / 10);
    let pnl_before = w.lp_state().pnl;
    assert!(pnl_before > 0, "vacuity: real positive PnL ({pnl_before})");
    // Accrue the asset forward and leave the book unsettled.
    let m = MARK.with(|c| c.get()) * 99 / 100;
    MARK.with(|c| c.set(m));
    let s = w.slot() + 1;
    w.env.svm.warp_to_slot(s);
    w.env.push_auth_mark_for_asset_as_admin(0, s, m);
    let _ = w.crank(w.lp); // accrues the asset; the counterparties are now stale
    let (_c, g) = w.env.market_state();
    let a = &g.assets[0];
    assert!(a.stale_account_count_long != 0 || a.stale_account_count_short != 0 || a.slot_last < w.slot(),
        "vacuity: the asset really is loss-stale");
    let _ = tp;
    let (r, o) = w4_restore(&mut w, 3, 0, owed);
    r.expect("falls back to capital (mode 1 behaviour)");
    assert!(o.repaid > 0);
    assert_eq!(o.cap0 - o.cap1, o.repaid, "all of it from capital: the PnL path is closed");
}

/// v2.2 fill events (security review 2026-10-07, L-6): tag 111 mode 3 has its OWN MOVE sub
/// (4, G9_RESTORE_PNL) carrying the released-profit part and the capital part separately
/// (a = from PnL, b = from capital, c = receivable outstanding after). It no longer reuses the
/// G9 sub with `c = 3` and `a = from_pnl + from_cap`. Each field is checked against the state:
/// the capital part is the LP's capital drop, the profit part is the rest of the repayment.
#[test]
fn w4_pnl_restore_event_splits_profit_and_capital() {
    let owed = 1_300_000u64;
    let size = U * 3 / 10;
    let g9_restore_pnl = |w: &P3| -> (u64, u64, u64) {
        let evs = fill_events::wrapper_events(&last_logs(), &w.env.program_id);
        assert_eq!(evs.len(), 1, "one MOVE per restore: {evs:?}");
        let fill_events::Event::Move { ix_tag, market, sub, asset_index, a, b, c } = evs[0].clone() else {
            panic!("expected a MOVE: {evs:?}")
        };
        assert_eq!((ix_tag, market, asset_index), (111, w.env.market, 0));
        assert_eq!(sub, 4, "mode 3 emits G9_RESTORE_PNL, never G9 (2): {evs:?}");
        (a, b, c)
    };

    // 1. Uncapped: profit first, capital for the remainder.
    let (mut w, _) = w4_profit_world(owed, 4, size);
    let (r, o) = w4_restore(&mut w, 3, 0, owed);
    r.expect("mode 3");
    let from_cap = o.cap0 - o.cap1;
    let from_pnl = o.repaid - from_cap;
    assert!(from_pnl > 0, "vacuity: part of the repayment came from profit");
    let (a, b, c) = g9_restore_pnl(&w);
    eprintln!("L-6 mode 3 uncapped: event a(from_pnl)={a} b(from_cap)={b} c(outstanding)={c}; state from_pnl={from_pnl} from_cap={from_cap}");
    assert_eq!(a as u128, from_pnl, "a = the released-profit part");
    assert_eq!(b as u128, from_cap, "b = the capital part (the LP's capital drop)");
    assert_eq!(a as u128 + b as u128, o.repaid, "a + b = the receivable's fall = insurance's gain");
    assert_eq!(o.ins, o.repaid);
    assert_eq!(c, backstop_st(&w), "c = the receivable still outstanding");
    assert_eq!(c as u128, owed as u128 - o.repaid);

    // 2. Capped below the profit available: all profit, no capital.
    let (mut p, _) = w4_profit_world(owed, 4, size);
    let (r, o) = w4_restore(&mut p, 3, 5_000, owed);
    r.expect("mode 3 capped");
    assert_eq!(o.cap0, o.cap1);
    assert_eq!(g9_restore_pnl(&p), (5_000, 0, owed - 5_000));

    // 3. The profit path closed (loss-stale asset): mode 3 repays from capital only and STILL
    //    reports under its own sub, with a = 0.
    let (mut s, _) = w4_profit_world(owed, 4, size);
    let m = MARK.with(|c| c.get()) * 99 / 100;
    MARK.with(|c| c.set(m));
    let slot = s.slot() + 1;
    s.env.svm.warp_to_slot(slot);
    s.env.push_auth_mark_for_asset_as_admin(0, slot, m);
    let _ = s.crank(s.lp);
    let (r, o) = w4_restore(&mut s, 3, 0, owed);
    r.expect("mode 3 falls back to capital");
    assert!(o.repaid > 0);
    assert_eq!(o.cap0 - o.cap1, o.repaid, "vacuity: all of it from capital");
    assert_eq!(g9_restore_pnl(&s), (0, o.repaid as u64, backstop_st(&s)));

    // 4. Control: mode 1 in the same world keeps the G9 sub (2) with c = 1 and a = the capital
    //    repaid; nothing about it changed.
    let (mut c1, _) = w4_profit_world(owed, 4, size);
    let (r, o) = w4_restore(&mut c1, 1, 0, owed);
    r.expect("mode 1");
    assert_eq!(
        fill_events::wrapper_events(&last_logs(), &c1.env.program_id),
        vec![fill_events::Event::Move {
            ix_tag: 111,
            market: c1.env.market,
            sub: 2,
            asset_index: 0,
            a: o.repaid as u64,
            b: backstop_st(&c1),
            c: 1,
        }]
    );
}

/// Mode 4 (and above) is still an invalid instruction; with nothing owed both restore modes are
/// refused.
#[test]
fn w4_mode_range_and_nothing_owed() {
    let (mut w, _tp) = w4_profit_world(0, 2, U * 3 / 10);
    let bad = backstop_111(&mut w, 4, 0, true);
    assert!(bad.is_err(), "mode 4 is invalid: {bad:?}");
    let none = backstop_111(&mut w, 3, 0, true);
    assert!(has(&none, INS_REFUSED), "mode 3 with nothing owed is refused: {none:?}");
    let none1 = backstop_111(&mut w, 1, 0, true);
    assert!(has(&none1, INS_REFUSED), "mode 1 with nothing owed is refused: {none1:?}");
}

/// W-10: units only on a single-asset market: 116 refuses a market configured with a second
/// asset, and a unitised market refuses activating a second asset. Control: capacity-1 116 ok.
#[test]
fn w10_units_single_asset_only() {
    let mut w = market_with_capacity(2);
    top_up_9(&mut w, 2_000_000, false).expect("seed");
    let slots = {
        let mut d = w.env.svm.get_account(&w.env.market).unwrap().data;
        let (_, g) = state::market_view_mut(&mut d).unwrap();
        g.header.config.max_market_slots.get()
    };
    let r = init_units(&mut w);
    eprintln!("W-10: capacity-2 market (configured slots {slots}) 116 -> {:?}", r.as_ref().map_err(|e| code(e)));
    assert_eq!(slots, 2, "vacuity: two configured assets");
    assert!(has(&r, INS_REFUSED), "116 on a multi-asset market refused: {r:?}");
    let mut c = P3::new();
    top_up_9(&mut c, 2_000_000, false).expect("seed");
    init_units(&mut c).expect("control: single-asset 116");
    assert_eq!(p4_flags(&c) & 1, 1);
}

/// S-6: an admin proposal cannot overwrite a pending PROTOCOL raise, and a deposit during the
/// pending raise must consent to the raised target (S-5). Control: the admin's own lowering is
/// accepted while no protocol proposal is pending (XP-1).
#[test]
fn s6_protocol_raise_not_overwritable_and_consent_binds_pending() {
    let mut w = P3::new();
    top_up_9(&mut w, 1_000_000, false).expect("seed");
    init_units(&mut w).expect("116");
    let p = craft_pool(&mut w, 1, 1);
    bind_and_burn(&mut w, &p);
    // Stake program-data mock: `up` is the stake upgrade authority.
    let up = Keypair::new();
    w.env.ensure_signer_account(up.pubkey());
    let pd_key = Pubkey::find_program_address(&[STAKE_PID.as_ref()], &solana_sdk::bpf_loader_upgradeable::id()).0;
    let mut pd = vec![0u8; 45];
    pd[0..4].copy_from_slice(&3u32.to_le_bytes());
    pd[12] = 1;
    pd[13..45].copy_from_slice(up.pubkey().as_ref());
    w.env.svm.set_account(pd_key, Account { lamports: 1_000_000_000, data: pd, owner: solana_sdk::bpf_loader_upgradeable::id(), executable: false, rent_epoch: 0 }).unwrap();
    let propose = |t: u16| { let mut d = vec![32u8]; d.extend_from_slice(&t.to_le_bytes()); d };
    stake_send(&mut w, propose(6_000), vec![AccountMeta::new_readonly(up.pubkey(), true), AccountMeta::new(p.pda, false), AccountMeta::new_readonly(pd_key, false)], &[&up]).expect("protocol raise");
    let admin = w.env.admin.insecure_clone();
    let r = stake_send(&mut w, propose(2_000), vec![AccountMeta::new_readonly(admin.pubkey(), true), AccountMeta::new(p.pda, false)], &[&admin]);
    assert!(st_code(&r, ST_NOT_PROTOCOL_AUTHORITY), "admin cannot overwrite the protocol raise: {r:?}");
    let a = staker(&mut w, &p, 1_000_000);
    let r = stake_deposit(&mut w, &p, &a, 1_000_000, Some(CONSENT));
    assert!(st_code(&r, ST_CONSENT_REQUIRED), "consent to the old target refused while a raise is pending: {r:?}");
    stake_deposit_consent(&mut w, &p, &a, 1_000_000, Some((CONSENT, 6_000, 3_000, 500))).expect("consent to the pending target");
}

// ═══════════ Re-review (2026-10-06) items R-1, R-2, R-6 + the reviewer's sec2 tests ═══════════

/// SEC2 (ported): dust (< 1e6) donated into the fund before genesis blocks 116 (liveness only,
/// R-3: the creator tops up to 1e6); exactly 1e6 passes.
#[test]
fn sec2_genesis_after_dust_donation() {
    let mut w = P3::new();
    top_up_9(&mut w, 999_999, false).expect("dust");
    let r = init_units(&mut w);
    assert!(has(&r, INS_REFUSED), "999,999 in the fund: 116 refused: {r:?}");
    top_up_9(&mut w, 1, false).expect("1 more atom (no units yet)");
    init_units(&mut w).expect("exactly 1e6 passes");
    let u = units(&w).unwrap();
    assert_eq!((u.units_total, u.units_creator), (1_000_000, 1_000_000));
}

/// SEC2 (ported): on an empty-fund ledger the first top-up is the genesis and needs >= 1e6.
#[test]
fn sec2_first_topup_is_genesis_min() {
    let mut w = P3::new();
    init_units(&mut w).expect("116 on an empty fund");
    assert!(has(&top_up_9(&mut w, 999_999, true), INS_REFUSED));
    top_up_9(&mut w, 1_000_000, true).expect("1e6");
}

fn sec2_pool_world(seed: u64) -> (P3, Pool) {
    let mut w = P3::new();
    top_up_9(&mut w, seed, false).expect("seed");
    init_units(&mut w).expect("116");
    let p = craft_pool(&mut w, 1, 1);
    bind_and_burn(&mut w, &p);
    (w, p)
}

/// SEC2 (ported): an inflated unit price. At price 3 (`U = 1e6, I = 3e6`) a 2e6 sync mints
/// 666,666 stake units (2 atoms of rounding, within 1 bp): accepted. At price 428,571 (`U = 7`)
/// the same sync would mint 4 units worth 1,714,284: refused.
#[test]
fn sec2_inflated_price_mint_bound() {
    let (mut w, p) = sec2_pool_world(3_000_000);
    set_units(&mut w, |u| { u.units_total = 1_000_000; u.units_creator = 1_000_000; u.units_stake = 0; });
    let a = staker(&mut w, &p, 4_000_000);
    stake_deposit(&mut w, &p, &a, 4_000_000, Some(CONSENT)).expect("dep");
    stake_sync(&mut w, &p).expect("sync at price 3 accepted");
    assert_eq!(units(&w).unwrap().units_stake, 666_666);
    let (mut w, p) = sec2_pool_world(3_000_000);
    set_units(&mut w, |u| { u.units_total = 7; u.units_creator = 7; u.units_stake = 0; });
    let a = staker(&mut w, &p, 4_000_000);
    stake_deposit(&mut w, &p, &a, 4_000_000, Some(CONSENT)).expect("dep");
    assert!(stake_sync(&mut w, &p).is_err(), "lossy mint refused");
    assert_eq!(units(&w).unwrap().units_stake, 0);
}

/// R-2: the burn side of the rounding bound. At price 428,571 (`U = 7`, I = 3e6) a 1-atom
/// creator withdrawal would burn a whole unit (428,571 atoms): refused. Controls: a withdrawal of
/// exactly one unit's value is admitted, and a full-class exit is always admitted.
#[test]
fn r2_lossy_burn_refused() {
    let mut w = P3::new();
    plant_pre_freeze_wallet_authority(&mut w); // authfreeze-d5d3ee7: pre-freeze creator-held authority
    top_up_9(&mut w, 3_000_000, false).unwrap();
    init_units(&mut w).unwrap();
    set_units(&mut w, |u| { u.units_total = 7; u.units_creator = 7; u.units_stake = 0; });
    init_units(&mut w).unwrap();
    let u = units(&w).unwrap();
    let free = u.snap_insurance_free_atoms;
    let (_, r) = withdraw_57(&mut w, 1, true);
    assert!(has(&r, INS_REFUSED), "1 atom for a whole unit refused: {r:?}");
    assert!(r.unwrap_err().contains("p4_ins_units_burn_lossy"), "refused by the burn bound");
    let one_unit = free / 7;
    let (_, ok) = withdraw_57(&mut w, one_unit, true);
    ok.expect("exactly one unit's value admitted");
    assert_eq!(units(&w).unwrap().units_total, 6);
    let u = units(&w).unwrap();
    let all = u.snap_insurance_free_atoms;
    let (_, full) = withdraw_57(&mut w, all, true);
    full.expect("full-class exit admitted");
    assert_eq!(units(&w).unwrap().units_creator, 0);
}

/// R-1 (2) + the reviewer's `sec2_g9_dust_seniors_epochs`: with DUST seniors (150,000 against a
/// 20,000,000 fund) on a creator-pushed mark, G9 can lend at most what the seniors have lost to
/// booked draws, in total, over any number of epochs (before: 50% of the fund in 4 epochs).
#[test]
fn sec2_g9_dust_seniors_epochs() {
    use percolator_prog::p4_rescue_ins::G9_EPOCH_SLOTS;
    let (mut w, _s, (_t, tp)) = underwater_world(90_000, 60_000, 1_000_000, 6);
    seed_units(&mut w, 20_000_000);
    let fund0 = w.env.market_state().1.insurance;
    for epoch in 0..4 {
        let r = g9(&mut w, &[tp]);
        let b = backstop_st(&w) as u128;
        eprintln!("SEC2 epoch {epoch}: g9 -> {:?}; outstanding {b} of fund {fund0}; senior drawn {}", r.as_ref().map_err(|e| code(e)), drawn(&w));
        if epoch == 0 {
            r.expect("the first draw goes through (vacuity)");
            assert!(b > 0);
        }
        assert!(b <= drawn(&w), "R-1 (2): outstanding {b} <= senior drawn {}", drawn(&w));
        assert!(b <= 150_000, "dust seniors unlock only dust: {b}");
        g9_wait(&mut w, &[tp], G9_EPOCH_SLOTS);
        for _ in 0..4 {
            let m = MARK.with(|c| c.get()) * 124 / 100;
            MARK.with(|c| c.set(m));
            w.push(m);
            let lp = w.lp;
            w.catch_up(&[tp, lp], 30);
        }
    }
}

/// R-1 (1), both build flavours. The P3 market is AuthMark (creator-pushed). On a MAINNET build
/// (no `devnet` feature; run with `R1_FLAVOUR=mainnet` and that `.so` as `INDEP_WRAPPER_SO`)
/// propose (2) and draw (0) are refused by the oracle gate before any account is read, and
/// restore (1) is not. On the devnet build (default) the override keeps G9 testable: propose is
/// admitted on the same AuthMark market.
#[test]
fn r1_g9_oracle_gate_devnet_override() {
    if std::env::var("R1_FLAVOUR").as_deref() == Ok("mainnet") {
        return; // running against the non-devnet .so: the ignored mainnet test covers it
    }
    let (mut w, _s, (_t, _tp)) = g9_world();
    seed_units(&mut w, 20_000_000);
    backstop_111(&mut w, 2, 0, true).expect("devnet override: propose admitted on AuthMark");
}

#[test]
#[ignore = "mainnet flavour: run scripts/mainnet-flavour-tests.sh (non-devnet .so, R1_FLAVOUR=mainnet)"]
fn r1_g9_oracle_gate_mainnet_refuses_authmark() {
    require_mainnet_flavour();
    let mut w = P3::new();
    w.lp = Pubkey::new_unique(); // no vault on this build (the bind needs the devnet pins)
    for mode in [2u8, 0] {
        let r = backstop_111(&mut w, mode, 0, false);
        eprintln!("R-1 mainnet 111 mode {mode} -> {:?}", r.as_ref().map_err(|e| code(e)));
        assert!(has(&r, INS_REFUSED), "mainnet: refused: {r:?}");
        assert!(r.unwrap_err().contains("p4_backstop_oracle_refused mode=3"), "by the oracle gate");
    }
    let r = backstop_111(&mut w, 1, 0, false);
    assert!(!r.as_ref().err().map_or(false, |e| e.contains("p4_backstop_oracle_refused")), "restore is never oracle-gated: {r:?}");
}

/// R-6: RESTORE leaves the vault LP at least 10% of IM above its initial margin. After a
/// repayment from a positioned LP, a second restore finds nothing more to repay and its log
/// shows equity >= IM + ceil(IM / 10) (the buffer binds, not the IM floor).
#[test]
fn r6_restore_leaves_im_buffer() {
    let (mut w, _s, (_t, tp)) = g9_world();
    seed_units(&mut w, 20_000_000);
    g9(&mut w, &[tp]).expect("draw");
    for _ in 0..4 {
        let m = MARK.with(|c| c.get()) * 80 / 100;
        MARK.with(|c| c.set(m.max(PRICE / 4)));
        w.push(m.max(PRICE / 4));
        let lp = w.lp;
        w.catch_up(&[tp, lp], 30);
    }
    let admin = w.env.admin.insecure_clone();
    w.junior_deposit(&admin, 3_000_000).expect("junior");
    let lpk = w.lp;
    let _ = w.crank(lpk);
    let b0 = backstop_st(&w);
    backstop_111(&mut w, 1, 0, true).expect("restore");
    let b1 = backstop_st(&w);
    assert!(b1 < b0, "vacuity: repaid");
    assert!(b1 > 0, "vacuity: the buffer, not the outstanding, limited the repayment");
    let r = backstop_111(&mut w, 1, 0, true);
    let e = r.expect_err("nothing more repayable");
    let i = e.find("p4_backstop_restore_nothing").expect("restore_nothing log");
    let field = |k: &str| -> u128 {
        let j = e[i..].find(k).unwrap() + i + k.len();
        e[j..].chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().unwrap()
    };
    let (equity, im) = (field("equity="), field("im="));
    eprintln!("R-6: backstop {b0} -> {b1}; LP equity {equity} IM {im}");
    assert!(im > 0, "vacuity: positioned");
    assert!(equity >= im + im.div_ceil(10), "R-6: >= 10% of IM above the floor: {equity} vs {im}");
}

// ═══════════ Round 4 (2026-10-06): R-7 leg sources, R-8 provenance, R-9 licence ═══════════
//
// The leg-source gate exists only on a MAINNET build (devnet keeps the testing override), so these
// run their real assertions with the non-devnet `.so` and `R1_FLAVOUR=mainnet`; the devnet build
// asserts the override instead. The gate runs before any vault account is read, so on the
// mainnet `.so` (where a vault cannot be bound) "gate passed" is read from its
// `p4_g9_oracle_gate_ok` log on the next (unrelated) refusal.

const ORACLE_AUTHENTICATED: u8 = 0;
const ORACLE_TRADE_DRIVEN: u8 = 1;

/// Rewrite asset 0's profile as a Hybrid with one leg `feed` (valid per the profile validator).
fn make_hybrid(w: &mut P3, feed: Pubkey, provenance: u8) {
    let mut acct = w.env.svm.get_account(&w.env.market).unwrap();
    {
        let (_, mut g) = state::market_view_mut(&mut acct.data).unwrap();
        let len = percolator_prog::constants::ASSET_ORACLE_PROFILE_LEN;
        let mut p: state::AssetOracleProfileV16 = bytemuck::pod_read_unaligned(&g.markets[0].wrapper[..len]);
        p.oracle_mode = 1;
        p.oracle_leg_count = 1;
        p.oracle_leg_flags = 0;
        p.oracle_leg_feeds = [[0u8; 32]; 3];
        p.oracle_leg_feeds[0] = feed.to_bytes();
        p.max_staleness_secs = 60;
        p.hybrid_soft_stale_slots = 50;
        p.mark_ewma_halflife_slots = 600;
        p.effective_price_provenance = provenance;
        state::validate_asset_oracle_profile(&p).expect("valid Hybrid profile");
        g.markets[0].wrapper[..len].copy_from_slice(bytemuck::bytes_of(&p));
    }
    w.env.svm.set_account(w.env.market, acct).unwrap();
}

/// The feed OWNER every test feed starts with (Chainlink `feed.owner` at +10, Switchboard
/// `authority` at +2056); R10-2 pins it into the allowlist record.
const FEED_OWNER: [u8; 32] = [0xF0; 32];

fn set_feed_owner(w: &mut P3, feed: Pubkey, feed_owner: [u8; 32]) {
    let mut a = w.env.svm.get_account(&feed).unwrap();
    a.data[10..42].copy_from_slice(&feed_owner);
    a.data[2_056..2_088].copy_from_slice(&feed_owner);
    w.env.svm.set_account(feed, a).unwrap();
}

fn feed_account(w: &mut P3, owner: Pubkey) -> Pubkey {
    let k = Pubkey::new_unique();
    w.env.svm.set_account(k, Account { lamports: 1_000_000_000, data: vec![0u8; 2_200], owner, executable: false, rent_epoch: 0 }).unwrap();
    set_feed_owner(w, k, FEED_OWNER);
    k
}

fn g9_allowlist_pda(w: &P3) -> Pubkey {
    state::derive_g9_feed_allowlist(&w.env.program_id).0
}

fn set_allowlist(w: &mut P3, signer: &Keypair, keys: Vec<[u8; 32]>) -> Result<u64, String> {
    w.env.ensure_signer_account(signer.pubkey());
    let (pd, list) = (w.program_data, g9_allowlist_pda(w));
    w.send(
        ProgInstruction::SetG9FeedAllowlist { keys },
        vec![
            AccountMeta::new(signer.pubkey(), true),
            AccountMeta::new_readonly(pd, false),
            AccountMeta::new(list, false),
            AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
        ],
        &[signer],
    )
}

fn allowlist_metas(w: &P3, signer: &Keypair) -> Vec<AccountMeta> {
    vec![
        AccountMeta::new(signer.pubkey(), true),
        AccountMeta::new_readonly(w.program_data, false),
        AccountMeta::new(g9_allowlist_pda(w), false),
        AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
    ]
}

/// R-10: tag 120 (propose; empty = cancel).
fn propose_allowlist(w: &mut P3, signer: &Keypair, keys: Vec<[u8; 32]>) -> Result<u64, String> {
    propose_allowlist_entries(w, signer, keys.into_iter().map(|k| (k, FEED_OWNER)).collect())
}

fn propose_allowlist_entries(w: &mut P3, signer: &Keypair, entries: Vec<([u8; 32], [u8; 32])>) -> Result<u64, String> {
    w.env.ensure_signer_account(signer.pubkey());
    let metas = allowlist_metas(w, signer);
    w.send(ProgInstruction::ProposeG9FeedAllowlist { entries }, metas, &[signer])
}

/// R-10: tag 121 (commit).
fn commit_allowlist(w: &mut P3, signer: &Keypair) -> Result<u64, String> {
    w.env.ensure_signer_account(signer.pubkey());
    let metas = allowlist_metas(w, signer);
    w.send(ProgInstruction::CommitG9FeedAllowlist, metas, &[signer])
}

const TIMELOCK: u64 = percolator_prog::constants::G9_ALLOWLIST_TIMELOCK_SLOTS;
const ALLOWLIST_TIMELOCK_ERR: u32 = 125;

fn allowlist_rec(w: &P3) -> state::G9FeedAllowlistV22 {
    state::read_g9_feed_allowlist(&w.env.svm.get_account(&g9_allowlist_pda(w)).unwrap().data).unwrap()
}

/// R-10: ADD `keys` (the new list in force) the only way an addition can happen: propose, wait the
/// full timelock, commit.
fn add_to_allowlist(w: &mut P3, signer: &Keypair, keys: Vec<[u8; 32]>) {
    propose_allowlist(w, signer, keys).expect("propose");
    let target = w.slot() + TIMELOCK;
    w.env.svm.warp_to_slot(target);
    commit_allowlist(w, signer).expect("commit after the delay");
}

/// Tag 111 PROPOSE with `tail` appended after the fixed accounts (no units ledger needed: the
/// gate runs first).
fn propose_with_tail(w: &mut P3, tail: &[Pubkey]) -> Result<u64, String> {
    let payer = w.env.payer.pubkey();
    let mut metas = vec![
        AccountMeta::new(payer, true),
        AccountMeta::new(w.env.market, false),
        AccountMeta::new_readonly(w.registry, false),
        AccountMeta::new(w.state_pda, false),
        AccountMeta::new(w.lp, false),
        AccountMeta::new(w.ledger0, false),
        AccountMeta::new(w.ledger1, false),
    ];
    metas.extend(tail.iter().map(|k| AccountMeta::new_readonly(*k, false)));
    w.send(ProgInstruction::InsuranceBackstopDraw { mode: 2, max_amount: 0 }, metas, &[])
}

fn gate_passed(r: &Result<u64, String>) -> bool {
    match r {
        Ok(_) => true,
        Err(e) => e.contains("p4_g9_oracle_gate_ok"),
    }
}
fn leg_refused(r: &Result<u64, String>) -> bool {
    r.as_ref().err().map_or(false, |e| e.contains("p4_backstop_leg_refused") && has(r, INS_REFUSED))
}
fn oracle_refused(r: &Result<u64, String>) -> bool {
    r.as_ref().err().map_or(false, |e| e.contains("p4_backstop_oracle_refused") && has(r, INS_REFUSED))
}

/// The mainnet-flavour tests must NEVER pass vacuously: they are `#[ignore]`d (reported as skipped in a
/// normal run) and, when run, panic unless `R1_FLAVOUR=mainnet` AND the mounted `.so` is the non-devnet
/// build (an unlisted-feed probe that the devnet override would admit proves the flavour).
fn require_mainnet_flavour() {
    assert_eq!(
        std::env::var("R1_FLAVOUR").as_deref(),
        Ok("mainnet"),
        "mainnet-flavour test: set R1_FLAVOUR=mainnet and INDEP_WRAPPER_SO to a NON-devnet .so (scripts/mainnet-flavour-tests.sh)"
    );
}

fn r7_world() -> P3 {
    let mut w = P3::new();
    w.lp = Pubkey::new_unique();
    w
}

/// R-7 (mainnet): a creator-made (unlisted) Switchboard feed is refused; the SAME feed once the
/// upgrade authority allowlists it is admitted; without the allowlist account in the tail it is
/// refused again (control). Devnet: the override admits the unlisted feed (testing only).
#[test]
#[ignore = "mainnet flavour: run scripts/mainnet-flavour-tests.sh (non-devnet .so, R1_FLAVOUR=mainnet)"]
fn r7_switchboard_leg_requires_allowlist() {
    require_mainnet_flavour();
    let mut w = r7_world();
    let feed = feed_account(&mut w, percolator_prog::oracle_v16::SWITCHBOARD_ON_DEMAND_MAINNET_PROGRAM_ID);
    make_hybrid(&mut w, feed, ORACLE_AUTHENTICATED);
    let r = propose_with_tail(&mut w, &[feed]);
    eprintln!("R-7 unlisted Switchboard -> {:?}", r.as_ref().map_err(|e| code(e)));
    assert!(leg_refused(&r), "creator-made Switchboard feed refused: {r:?}");
    let up = w.upgrade.insecure_clone();
    add_to_allowlist(&mut w, &up, vec![feed.to_bytes()]);
    let list = g9_allowlist_pda(&w);
    let r = propose_with_tail(&mut w, &[list, feed]);
    eprintln!("R-7 allowlisted Switchboard -> {:?}", r.as_ref().map_err(|e| code(e)));
    assert!(gate_passed(&r), "allowlisted feed admitted by the gate: {r:?}");
    let r = propose_with_tail(&mut w, &[feed]);
    assert!(leg_refused(&r), "control: allowlist account omitted -> refused: {r:?}");
    // A different listed key does not help an unlisted leg.
    let other = feed_account(&mut w, percolator_prog::oracle_v16::SWITCHBOARD_ON_DEMAND_MAINNET_PROGRAM_ID);
    add_to_allowlist(&mut w, &up, vec![other.to_bytes()]);
    let r = propose_with_tail(&mut w, &[list, feed]);
    assert!(leg_refused(&r), "control: only another feed listed -> refused: {r:?}");
}

/// R-12 (mainnet): a Chainlink store feed is NOT trusted by its owner alone (the store's
/// `create_feed` is open to any signer, see `evidence/r12-chainlink-store-*`): unlisted it is
/// refused; once the upgrade authority lists it (propose, 216,000 slots, commit) it is admitted.
/// Controls: the leg account omitted, a listed key but another Chainlink account, the allowlist
/// omitted from the tail, and a Pyth-owned leg are refused.
#[test]
#[ignore = "mainnet flavour: run scripts/mainnet-flavour-tests.sh (non-devnet .so, R1_FLAVOUR=mainnet)"]
fn r12_chainlink_leg_requires_allowlist() {
    require_mainnet_flavour();
    let mut w = r7_world();
    let feed = feed_account(&mut w, percolator_prog::oracle_v16::CHAINLINK_STORE_PROGRAM_ID);
    make_hybrid(&mut w, feed, ORACLE_AUTHENTICATED);
    let r = propose_with_tail(&mut w, &[feed]);
    eprintln!("R-12 unlisted Chainlink -> {:?}", r.as_ref().map_err(|e| code(e)));
    assert!(leg_refused(&r), "R-12: an unlisted store-owned feed is refused: {r:?}");
    let up = w.upgrade.insecure_clone();
    add_to_allowlist(&mut w, &up, vec![feed.to_bytes()]);
    let list = g9_allowlist_pda(&w);
    let r = propose_with_tail(&mut w, &[list, feed]);
    eprintln!("R-12 listed Chainlink -> {:?}", r.as_ref().map_err(|e| code(e)));
    assert!(gate_passed(&r), "listed Chainlink admitted: {r:?}");
    assert!(leg_refused(&propose_with_tail(&mut w, &[list])), "control: leg account omitted");
    assert!(leg_refused(&propose_with_tail(&mut w, &[feed])), "control: allowlist omitted from the tail");
    let other = feed_account(&mut w, percolator_prog::oracle_v16::CHAINLINK_STORE_PROGRAM_ID);
    assert!(leg_refused(&propose_with_tail(&mut w, &[list, other])), "control: Chainlink account with another key");
    let pyth = feed_account(&mut w, percolator_prog::oracle_v16::PYTH_RECEIVER_PROGRAM_ID);
    make_hybrid(&mut w, pyth, ORACLE_AUTHENTICATED);
    assert!(leg_refused(&propose_with_tail(&mut w, &[list, pyth])), "control: Pyth leg refused (no Pyth)");
}

/// R12-2 (mainnet): `Aio4gaX...` (the Switchboard DEVNET program id) is deployed and upgradeable on
/// mainnet under a different authority, so an account it owns is NOT a Switchboard feed on a
/// mainnet build: refused even when its key is on the allowlist. Control: the real On-Demand
/// program id is admitted once listed.
#[test]
#[ignore = "mainnet flavour: run scripts/mainnet-flavour-tests.sh (non-devnet .so, R1_FLAVOUR=mainnet)"]
fn r12_switchboard_devnet_program_refused_on_mainnet() {
    require_mainnet_flavour();
    let mut w = r7_world();
    let dev = feed_account(&mut w, percolator_prog::oracle_v16::SWITCHBOARD_ON_DEMAND_DEVNET_PROGRAM_ID);
    make_hybrid(&mut w, dev, ORACLE_AUTHENTICATED);
    let up = w.upgrade.insecure_clone();
    add_to_allowlist(&mut w, &up, vec![dev.to_bytes()]);
    let list = g9_allowlist_pda(&w);
    let r = propose_with_tail(&mut w, &[list, dev]);
    assert!(leg_refused(&r), "a feed owned by the Switchboard DEVNET id is refused on mainnet, even listed: {r:?}");
    let real = feed_account(&mut w, percolator_prog::oracle_v16::SWITCHBOARD_ON_DEMAND_MAINNET_PROGRAM_ID);
    make_hybrid(&mut w, real, ORACLE_AUTHENTICATED);
    add_to_allowlist(&mut w, &up, vec![real.to_bytes()]);
    let r = propose_with_tail(&mut w, &[list, real]);
    assert!(gate_passed(&r), "control: the real On-Demand program, listed: {r:?}");
}

/// R10-2 (mainnet): the allowlist pins the feed OWNER. A listed Chainlink feed whose `feed.owner`
/// changes afterwards (the owner can change the writer) stops qualifying; the same for a Switchboard
/// feed whose `authority` changes. Control: restoring the owner re-qualifies it; a feed listed with
/// a DIFFERENT pinned owner never qualified.
#[test]
#[ignore = "mainnet flavour: run scripts/mainnet-flavour-tests.sh (non-devnet .so, R1_FLAVOUR=mainnet)"]
fn r10_listed_feed_owner_change_disqualifies() {
    require_mainnet_flavour();
    for program in [
        percolator_prog::oracle_v16::CHAINLINK_STORE_PROGRAM_ID,
        percolator_prog::oracle_v16::SWITCHBOARD_ON_DEMAND_MAINNET_PROGRAM_ID,
    ] {
        let mut w = r7_world();
        let feed = feed_account(&mut w, program);
        make_hybrid(&mut w, feed, ORACLE_AUTHENTICATED);
        let up = w.upgrade.insecure_clone();
        add_to_allowlist(&mut w, &up, vec![feed.to_bytes()]);
        let list = g9_allowlist_pda(&w);
        assert!(gate_passed(&propose_with_tail(&mut w, &[list, feed])), "listed + owner matches");
        set_feed_owner(&mut w, feed, [0xEE; 32]);
        let r = propose_with_tail(&mut w, &[list, feed]);
        assert!(leg_refused(&r), "the owner changed: the listed feed stops qualifying ({program}): {r:?}");
        set_feed_owner(&mut w, feed, FEED_OWNER);
        assert!(gate_passed(&propose_with_tail(&mut w, &[list, feed])), "control: owner restored");
        // Listed with a different pinned owner: never qualified.
        let other = feed_account(&mut w, program);
        make_hybrid(&mut w, other, ORACLE_AUTHENTICATED);
        propose_allowlist_entries(&mut w, &up, vec![(other.to_bytes(), [0xAB; 32])]).expect("propose");
        let t = w.slot() + TIMELOCK;
        w.env.svm.warp_to_slot(t);
        commit_allowlist(&mut w, &up).expect("commit");
        let r = propose_with_tail(&mut w, &[list, other]);
        assert!(leg_refused(&r), "pinned owner differs from the feed's owner: {r:?}");
    }
}

/// Devnet flavour: the override admits an unlisted feed (testing only); the mainnet flavour tests
/// above assert the opposite against the non-devnet `.so`.
#[test]
fn g9_devnet_override_admits_an_unlisted_feed() {
    if std::env::var("R1_FLAVOUR").as_deref() == Ok("mainnet") {
        return; // running against the non-devnet .so: the ignored mainnet tests cover it
    }
    let mut w = r7_world();
    let feed = feed_account(&mut w, percolator_prog::oracle_v16::SWITCHBOARD_ON_DEMAND_MAINNET_PROGRAM_ID);
    make_hybrid(&mut w, feed, ORACLE_AUTHENTICATED);
    let r = propose_with_tail(&mut w, &[feed]);
    assert!(r.as_ref().err().map_or(false, |e| e.contains("p4_g9_oracle_gate_ok override=1")), "devnet override: {r:?}");
}

/// R-8 (mainnet): a Hybrid whose effective price fell back to the trade-driven mark is refused,
/// even with a Chainlink leg. Control: the same market AUTHENTICATED passes the gate.
#[test]
#[ignore = "mainnet flavour: run scripts/mainnet-flavour-tests.sh (non-devnet .so, R1_FLAVOUR=mainnet)"]
fn r8_trade_driven_provenance_refused() {
    require_mainnet_flavour();
    let mut w = r7_world();
    let feed = feed_account(&mut w, percolator_prog::oracle_v16::CHAINLINK_STORE_PROGRAM_ID);
    make_hybrid(&mut w, feed, ORACLE_TRADE_DRIVEN);
    let r = propose_with_tail(&mut w, &[feed]);
    eprintln!("R-8 trade-driven -> {:?}", r.as_ref().map_err(|e| code(e)));
    assert!(oracle_refused(&r), "trade-driven fallback refused: {r:?}");
    make_hybrid(&mut w, feed, ORACLE_AUTHENTICATED);
    let up = w.upgrade.insecure_clone();
    add_to_allowlist(&mut w, &up, vec![feed.to_bytes()]);
    let list = g9_allowlist_pda(&w);
    assert!(gate_passed(&propose_with_tail(&mut w, &[list, feed])), "control: authenticated passes");
}

/// Tags 117 / 120 / 121 are upgrade-authority only and validate their list (both build flavours).
#[test]
fn r7_allowlist_setter_is_authority_only_and_validated() {
    let mut w = r7_world();
    let k = Pubkey::new_unique().to_bytes();
    let stranger = Keypair::new();
    assert!(propose_allowlist(&mut w, &stranger, vec![k]).is_err(), "non-authority propose refused");
    assert!(set_allowlist(&mut w, &stranger, vec![]).is_err(), "non-authority 117 refused");
    assert!(commit_allowlist(&mut w, &stranger).is_err(), "non-authority commit refused");
    assert!(w.env.svm.get_account(&g9_allowlist_pda(&w)).map_or(true, |a| a.data.is_empty()), "nothing created");
    let up = w.upgrade.insecure_clone();
    assert!(propose_allowlist(&mut w, &up, vec![k, k]).is_err(), "duplicates refused");
    assert!(propose_allowlist(&mut w, &up, vec![[0u8; 32]]).is_err(), "zero key refused");
    assert!(propose_allowlist(&mut w, &up, (0..17u8).map(|i| [i + 1; 32]).collect()).is_err(), "17 keys refused");
    add_to_allowlist(&mut w, &up, vec![k]);
    let l = allowlist_rec(&w);
    assert_eq!((l.count, l.keys[0], l.pending_count, l.pending_slot_u64()), (1, k, 0, 0));
    set_allowlist(&mut w, &up, vec![]).expect("authority clears it (a removal)");
    assert_eq!(allowlist_rec(&w).count, 0);
}

/// R-10: the timelock. An ADDED feed is in force only after `G9_ALLOWLIST_TIMELOCK_SLOTS`; commit
/// one slot early is refused (125), at the boundary it succeeds; the list in force never changes
/// before the commit. Both build flavours (the handlers do not depend on the flavour).
#[test]
fn r10_addition_needs_the_full_delay() {
    let mut w = r7_world();
    let up = w.upgrade.insecure_clone();
    let a = Pubkey::new_unique().to_bytes();
    propose_allowlist(&mut w, &up, vec![a]).expect("propose");
    let p = allowlist_rec(&w);
    assert_eq!((p.count, p.pending_count), (0, 1), "nothing in force yet");
    assert!(p.pending_slot_u64() != 0);
    // Immediately: refused.
    let r = commit_allowlist(&mut w, &up);
    assert!(has(&r, ALLOWLIST_TIMELOCK_ERR), "commit at once refused: {r:?}");
    // One slot short of the delay: refused.
    w.env.svm.warp_to_slot(p.pending_slot_u64() + TIMELOCK - 1);
    let r = commit_allowlist(&mut w, &up);
    assert!(has(&r, ALLOWLIST_TIMELOCK_ERR), "commit one slot early refused: {r:?}");
    assert_eq!(allowlist_rec(&w).count, 0, "still nothing in force");
    // Exactly at the delay: accepted.
    w.env.svm.warp_to_slot(p.pending_slot_u64() + TIMELOCK);
    commit_allowlist(&mut w, &up).expect("commit at the boundary");
    let l = allowlist_rec(&w);
    assert_eq!((l.count, l.keys[0], l.pending_count, l.pending_slot_u64()), (1, a, 0, 0));
    // A commit with no proposal is refused (replay).
    let r = commit_allowlist(&mut w, &up);
    assert!(has(&r, ALLOWLIST_TIMELOCK_ERR), "no proposal -> refused: {r:?}");
}

/// R-10: tag 117 can no longer ADD (negative control for the old instant replacement); a removal
/// is immediate and also cancels an open proposal that predates it.
#[test]
fn r10_tag_117_is_removal_only() {
    let mut w = r7_world();
    let up = w.upgrade.insecure_clone();
    let (a, b, c) = (Pubkey::new_unique().to_bytes(), Pubkey::new_unique().to_bytes(), Pubkey::new_unique().to_bytes());
    // The old behaviour (instant replace on a fresh list) is refused.
    let r = set_allowlist(&mut w, &up, vec![a]);
    assert!(has(&r, ALLOWLIST_TIMELOCK_ERR), "an addition through 117 is refused: {r:?}");
    assert!(w.env.svm.get_account(&g9_allowlist_pda(&w)).map_or(true, |x| x.data.is_empty()), "nothing created");
    add_to_allowlist(&mut w, &up, vec![a, b]);
    // Adding c while keeping a: refused; the list is unchanged.
    let r = set_allowlist(&mut w, &up, vec![a, c]);
    assert!(has(&r, ALLOWLIST_TIMELOCK_ERR), "replacement that adds c refused: {r:?}");
    assert_eq!(allowlist_rec(&w).count, 2);
    // A pending addition, then an immediate removal: the removal lands NOW and cancels the proposal.
    propose_allowlist(&mut w, &up, vec![a, b, c]).expect("propose adding c");
    set_allowlist(&mut w, &up, vec![a]).expect("removal of b is immediate");
    let l = allowlist_rec(&w);
    assert_eq!((l.count, l.keys[0], l.pending_count, l.pending_slot_u64()), (1, a, 0, 0), "removal cancelled the proposal");
    let target = w.slot() + TIMELOCK;
    w.env.svm.warp_to_slot(target);
    let r = commit_allowlist(&mut w, &up);
    assert!(has(&r, ALLOWLIST_TIMELOCK_ERR), "the cancelled proposal cannot commit: {r:?}");
    assert_eq!(allowlist_rec(&w).count, 1, "b stays removed, c never added");
}

/// R-10: a second proposal restarts the delay; an empty proposal cancels (and is refused when
/// nothing is open); the delay is the constant 216,000 on every build.
#[test]
fn r10_reproposal_restarts_and_cancel() {
    let mut w = r7_world();
    let up = w.upgrade.insecure_clone();
    let (a, b) = (Pubkey::new_unique().to_bytes(), Pubkey::new_unique().to_bytes());
    assert_eq!(TIMELOCK, 216_000, "the S-6 floor");
    let r = propose_allowlist(&mut w, &up, vec![]);
    assert!(has(&r, ALLOWLIST_TIMELOCK_ERR), "cancel with nothing open refused: {r:?}");
    propose_allowlist(&mut w, &up, vec![a]).expect("first");
    let first = allowlist_rec(&w).pending_slot_u64();
    w.env.svm.warp_to_slot(first + TIMELOCK - 10);
    propose_allowlist(&mut w, &up, vec![a, b]).expect("replace");
    let second = allowlist_rec(&w);
    assert!(second.pending_slot_u64() > first && second.pending_count == 2, "replaced and restarted");
    // The OLD due slot passes: the replaced proposal is not yet committable.
    w.env.svm.warp_to_slot(first + TIMELOCK + 5);
    let r = commit_allowlist(&mut w, &up);
    assert!(has(&r, ALLOWLIST_TIMELOCK_ERR), "a replaced proposal restarts the clock: {r:?}");
    // Cancel: nothing can commit.
    propose_allowlist(&mut w, &up, vec![]).expect("cancel");
    let l = allowlist_rec(&w);
    assert_eq!((l.pending_count, l.pending_slot_u64()), (0, 0));
    w.env.svm.warp_to_slot(second.pending_slot_u64() + TIMELOCK + 5);
    let r = commit_allowlist(&mut w, &up);
    assert!(has(&r, ALLOWLIST_TIMELOCK_ERR), "cancelled -> refused: {r:?}");
    assert_eq!(allowlist_rec(&w).count, 0);
}

/// R-9: the G9 licence is the seniors' loss STILL outstanding. With the seniors' outstanding draw
/// cut to X (as after a partial restore), a draw moves at most X; control: untouched, the draw is
/// deficit-limited (> X).
#[test]
fn r9_licence_shrinks_with_senior_recovery() {
    let x: u128 = 300_000;
    let set_senior_out = |w: &mut P3, v: u128| {
        let mut st = w.env.svm.get_account(&w.state_pda).unwrap();
        st.data[16 + 240..16 + 256].copy_from_slice(&v.to_le_bytes());
        w.env.svm.set_account(w.state_pda, st).unwrap();
    };
    let (mut w, _s, (_t, tp)) = g9_world();
    seed_units(&mut w, 20_000_000);
    g9(&mut w, &[tp]).expect("control draw");
    let full = backstop_st(&w) as u128;
    assert!(full > x, "control: unlimited draw {full} > {x}");
    let (mut w, _s, (_t, tp)) = g9_world();
    seed_units(&mut w, 20_000_000);
    backstop_111(&mut w, 2, 0, true).expect("propose");
    g9_wait(&mut w, &[tp], percolator_prog::p4_rescue_ins::G9_DELAY_SLOTS);
    set_senior_out(&mut w, x);
    let r = backstop_111(&mut w, 0, 0, true);
    eprintln!("R-9 draw with senior outstanding {x} -> {:?}; backstop {}", r.as_ref().map_err(|e| code(e)), backstop_st(&w));
    r.expect("draw");
    assert_eq!(backstop_st(&w) as u128, x, "licence = seniors' outstanding loss");
}

/// Item 4 (tag 94 on a PINNED build). Needs the `mainnet-ids-test-placeholders` `.so` (pinned wrapper
/// `[0xA2; 32]`, pinned vault-LP matcher `[0xA3; 32]`): run with `PIN_FLAVOUR=1` and that `.so` as
/// `INDEP_WRAPPER_SO` (`scripts/pin-flavour-tests.sh`). A vault LP CAN be created under the pinned
/// matcher id; under ANY other matcher id tag 94 is refused with `VaultLpMatcherNotApproved`, so the
/// pin is what decides (on a build with no pin tag 94 is refused for every matcher).
#[test]
#[ignore = "pinned flavour: run scripts/pin-flavour-tests.sh (mainnet-ids-test-placeholders .so, PIN_FLAVOUR=1)"]
fn pin_tag94_vault_lp_only_under_the_pinned_matcher() {
    assert_eq!(std::env::var("PIN_FLAVOUR").as_deref(), Ok("1"), "set PIN_FLAVOUR=1 and use the placeholder-pin .so");
    // Control: the pinned matcher: the vault LP is created.
    let mut w = P3::new();
    w.create_vault();
    let admin = w.env.admin.insecure_clone();
    let r = w.init_vault_lp(&admin, 1_000);
    assert!(r.is_ok(), "tag 94 under the pinned matcher must succeed on a pinned build: {r:?}");
    assert_ne!(w.lp, Pubkey::default());
    // Negative control: any other matcher id is refused.
    let refused = percolator_prog::error::PercolatorError::VaultLpMatcherNotApproved as u32;
    for other in [Pubkey::new_from_array([0xA4; 32]), Pubkey::new_unique()] {
        let mut w2 = P3::new_with_matcher(Some(other));
        w2.create_vault();
        let admin2 = w2.env.admin.insecure_clone();
        let r2 = w2.init_vault_lp(&admin2, 1_000);
        assert!(has(&r2, refused), "tag 94 under matcher {other} must be refused ({refused}): {r2:?}");
    }
}

// ── GH#566: the caller's `max_amount` must not spend the proposal ───────────────────────────────

/// REGRESSION. A draw short-changed by the CALLER's `max_amount` leaves the proposal executable,
/// so the recapitalisation it exists for can still happen in the same window.
///
/// FAILS ON PRISTINE `aca02ba6`: there the 1-atom draw sets `g9_pending_slot = 0`, the follow-up
/// draw is refused `p4_backstop_not_executable`, and the real draw needs a fresh PROPOSE plus
/// another `G9_DELAY_SLOTS` — repeatable by anyone, at one transaction per window, since tag 111 is
/// permissionless.
#[test]
fn gh566_a_caller_capped_draw_does_not_consume_the_proposal() {
    use percolator_prog::p4_rescue_ins::G9_DELAY_SLOTS;
    let (mut w, _s, (_tk, tp)) = g9_world();
    seed_units(&mut w, 20_000_000);

    backstop_111(&mut w, 2, 0, true).expect("propose");
    let pending = units(&w).unwrap().g9_pending_slot;
    assert!(pending > 0, "proposal recorded");
    g9_wait(&mut w, &[tp], G9_DELAY_SLOTS);

    // A 1-atom draw moves one atom and MUST leave the proposal alone.
    backstop_111(&mut w, 0, 1, true).expect("1-atom draw accepted");
    assert_eq!(backstop_st(&w), 1, "one atom lent");
    assert_eq!(
        units(&w).unwrap().g9_pending_slot,
        pending,
        "a caller-capped draw must NOT consume the proposal"
    );

    // ...so the real recapitalisation still lands, in the same window, with no new proposal.
    backstop_111(&mut w, 0, 0, true).expect("the full draw still lands");
    let total = backstop_st(&w);
    assert!(total > 1_000, "the recapitalisation actually happened, total lent {total}");
    assert_eq!(
        units(&w).unwrap().g9_pending_slot,
        0,
        "the FULL draw does consume the proposal"
    );
}

/// CONTROL: an uncapped draw still consumes the proposal, and still lends the full amount. This is
/// the behaviour the fix must not change, and it passes before and after.
#[test]
fn gh566_an_uncapped_draw_still_consumes_the_proposal() {
    use percolator_prog::p4_rescue_ins::G9_DELAY_SLOTS;
    let (mut w, _s, (_tk, tp)) = g9_world();
    seed_units(&mut w, 20_000_000);

    backstop_111(&mut w, 2, 0, true).expect("propose");
    let ins_before = w.env.market_state().1.insurance;
    g9_wait(&mut w, &[tp], G9_DELAY_SLOTS);

    backstop_111(&mut w, 0, 0, true).expect("uncapped draw");
    let lent = backstop_st(&w);
    assert!(lent > 1_000, "an uncapped draw lends real money, got {lent}");
    assert_eq!(
        w.env.market_state().1.insurance,
        ins_before - lent as u128,
        "insurance fell by exactly what was lent"
    );
    assert_eq!(units(&w).unwrap().g9_pending_slot, 0, "consumed by a full draw");

    // And a second draw on the consumed proposal is refused, as before.
    let r = backstop_111(&mut w, 0, 0, true);
    assert!(has(&r, INS_REFUSED), "no second draw on a consumed proposal: {r:?}");
}

/// GH#566 review: splitting the recapitalisation into caller-capped draws lends EXACTLY what one
/// uncapped draw lends, never more. The protocol caps (cumulative licence, R-9 senior-drawn room,
/// W-2(c) epoch cap) are re-evaluated on every draw against the running `outstanding` and epoch
/// total, so leaving the proposal open after a short draw cannot be used to exceed them; and only
/// the draw the caller's cap did not bind consumes the proposal.
#[test]
fn gh566_split_draws_lend_no_more_than_one_uncapped_draw() {
    use percolator_prog::p4_rescue_ins::G9_DELAY_SLOTS;
    // Reference: the same world, one uncapped draw.
    let lent_once = {
        let (mut w, _s, (_tk, tp)) = g9_world();
        seed_units(&mut w, 20_000_000);
        backstop_111(&mut w, 2, 0, true).expect("propose");
        g9_wait(&mut w, &[tp], G9_DELAY_SLOTS);
        backstop_111(&mut w, 0, 0, true).expect("uncapped draw");
        backstop_st(&w)
    };
    assert!(lent_once > 1_000, "vacuity: the reference draw lends real money, got {lent_once}");

    let (mut w, _s, (_tk, tp)) = g9_world();
    seed_units(&mut w, 20_000_000);
    backstop_111(&mut w, 2, 0, true).expect("propose");
    let pending = units(&w).unwrap().g9_pending_slot;
    let ins_before = w.env.market_state().1.insurance;
    g9_wait(&mut w, &[tp], G9_DELAY_SLOTS);
    backstop_111(&mut w, 0, 1, true).expect("1-atom draw");
    backstop_111(&mut w, 0, (lent_once / 2) as u128, true).expect("half draw");
    assert_eq!(backstop_st(&w), 1 + lent_once / 2);
    assert_eq!(units(&w).unwrap().g9_pending_slot, pending, "caller-capped draws leave the proposal open");
    // A cap ABOVE what the protocol allows does not bind, so this draw consumes the proposal.
    backstop_111(&mut w, 0, u64::MAX as u128, true).expect("the rest");
    assert_eq!(backstop_st(&w), lent_once, "split draws lend exactly one uncapped draw's amount");
    assert_eq!(
        w.env.market_state().1.insurance,
        ins_before - lent_once as u128,
        "insurance fell by exactly what was lent"
    );
    assert_eq!(units(&w).unwrap().g9_pending_slot, 0, "consumed once the caller's cap stopped binding");
    let r = backstop_111(&mut w, 0, 0, true);
    assert!(has(&r, INS_REFUSED), "no further draw on the consumed proposal: {r:?}");
}

// ═══════════ GH#654: asset-0 insurance with no unit outstanding ═══════════
//
// Budget inflows that mint no units (the maintenance fee, the crank's insurance delta,
// CloseResolved) can give the fund value while `units_total == 0`: after a tag 116 on an empty
// fund, or after the holders' full exit. Insurance, budget and unit values come only from real
// instructions; token accounts, the crafted stake pool and one mint supply are test setup.

const MFEE: u128 = 58;

/// Tag 88 (marketauth = admin): a maintenance fee, so SyncMaintenanceFee credits asset-0 insurance.
fn set_maintenance_fee(w: &mut P3, rate: u128) {
    let admin = w.env.admin.insecure_clone();
    let m = w.env.market;
    let metas = vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(m, false)];
    w.send(ProgInstruction::UpdateMaintenanceFeePerSlot { maintenance_fee_per_slot: rate }, metas, &[&admin]).expect("88");
}
fn budget(w: &P3) -> u128 {
    w.env.market_state().1.insurance_domain_budget_remaining_total
}
/// A trader with capital whose maintenance fee is synced (permissionless) up to `to_slot`.
fn fee_trader(w: &mut P3, to_slot: u64) -> (Keypair, Pubkey) {
    let (t, p) = w.trader(100_000_000);
    for s in [to_slot / 2, to_slot] {
        w.env.svm.warp_to_slot(s);
        w.env.svm.expire_blockhash();
        w.env.sync_maintenance_fee_with_cu(p, None, s);
    }
    (t, p)
}
/// The trader exits while Live, then the market resolves with nothing left on it.
fn exit_and_resolve(w: &mut P3, t: &Keypair, p: Pubkey) {
    let cap = w.env.portfolio_state(p).capital;
    w.env.svm.expire_blockhash();
    w.env.withdraw(t, p, cap);
    w.env.svm.expire_blockhash();
    w.env.close_portfolio_with_cu(t, p);
    w.env.svm.expire_blockhash();
    w.env.resolve();
}
/// afr4: stake tag 29 (RecoverTerminalInsurance), the module's own SIGNED terminal tag 41 (invoke_signed with
/// vault_auth). FIRST_LOSS (risk_mode 1): [9] units PDA + [10] the creator's (admin's) token account; FEE_ONLY: the
/// creator's token account (+ the units ledger once created) as the optional tail.
fn stake_29(w: &mut P3, p: &Pool, amount: u64, creator: Pubkey) -> Result<u64, String> {
    let first_loss = w.env.svm.get_account(&p.pda).unwrap().data[408] == 1;
    let (m, v, va, pid) = (w.env.market, w.env.vault, w.env.vault_authority, w.env.program_id);
    let mut metas = vec![
        AccountMeta::new_readonly(Pubkey::new_unique(), false),
        AccountMeta::new(p.pda, false),
        AccountMeta::new(p.vault, false),
        AccountMeta::new_readonly(p.vault_auth, false),
        AccountMeta::new(m, false),
        AccountMeta::new(v, false),
        AccountMeta::new_readonly(va, false),
        AccountMeta::new_readonly(spl_token::ID, false),
        AccountMeta::new_readonly(pid, false),
    ];
    if first_loss {
        metas.push(AccountMeta::new(units_pda(w), false));
    }
    metas.push(AccountMeta::new(creator, false));
    // FEE_ONLY on a unitised market (stake afr4 08ed28db): the units ledger rides in the optional tail.
    if !first_loss && units(w).is_some() {
        metas.push(AccountMeta::new(units_pda(w), false));
    }
    let mut data = vec![29u8];
    data.extend_from_slice(&amount.to_le_bytes());
    stake_send(w, data, metas, &[])
}
/// Tag 41 naming `authority`, paid to its token account `dest`, with the units ledger.
fn withdraw_41(w: &mut P3, authority: Pubkey, signer: Option<&Keypair>, dest: Pubkey, amount: u128) -> Result<u64, String> {
    let mut metas = vec![
        AccountMeta::new_readonly(authority, signer.is_some()),
        AccountMeta::new(w.env.market, false),
        AccountMeta::new(dest, false),
        AccountMeta::new(w.env.vault, false),
        AccountMeta::new_readonly(w.env.vault_authority, false),
        AccountMeta::new_readonly(spl_token::ID, false),
    ];
    if units(w).is_some() {
        metas.push(AccountMeta::new(units_pda(w), false));
    }
    let signers: Vec<&Keypair> = signer.into_iter().collect();
    w.send(ProgInstruction::WithdrawInsurance { amount }, metas, &signers)
}
/// CloseSlab (tag 13); `[6]` is the collateral mint, which a residue retirement burns from.
fn close_slab(w: &mut P3) -> Result<u64, String> {
    let admin = w.env.admin.insecure_clone();
    let dest = w.token(admin.pubkey(), 0);
    let authority_epoch = w.env.control_sequences(0).authority_epoch;
    let metas = vec![
        AccountMeta::new(admin.pubkey(), true),
        AccountMeta::new(w.env.market, false),
        AccountMeta::new(w.env.vault, false),
        AccountMeta::new_readonly(w.env.vault_authority, false),
        AccountMeta::new(dest, false),
        AccountMeta::new_readonly(spl_token::ID, false),
        AccountMeta::new(w.env.mint, false),
    ];
    // sync-1ec11db F1: the aux PDAs CloseSlab closes (refuses 137 without them).
    let mut metas = metas;
    let data = w.env.svm.get_account(&w.env.market).unwrap().data;
    metas.extend(
        percolator_prog::state::close_slab_aux_accounts(&w.env.program_id, &w.env.market, &data)
            .unwrap()
            .into_iter()
            .map(|k| AccountMeta::new(k, false)),
    );
    w.send(ProgInstruction::CloseSlab { authority_epoch }, metas, &[&admin])
}
fn closed(w: &P3) -> bool {
    let d = w.env.svm.get_account(&w.env.market).unwrap().data;
    d.len() == percolator_prog::constants::HEADER_LEN && d[10] == percolator_prog::constants::KIND_CLOSED_MARKET
}

/// Resolve-time payout of the whole asset-0 budget by tag 41 to `authority`'s `dest`, then CloseSlab.
fn pay_out_and_close(w: &mut P3, authority: Pubkey, signer: Option<&Keypair>, dest: Pubkey) -> u128 {
    let all = budget(w);
    let before = w.tok(&dest) as u128;
    withdraw_41(w, authority, signer, dest, all).expect("tag 41 pays the whole asset-0 budget");
    assert_eq!(w.tok(&dest) as u128 - before, all);
    if let Some(u) = units(w) {
        assert_eq!((u.units_total, u.units_creator, u.units_stake), (0, 0, 0), "every unit burned");
    }
    assert_eq!(budget(w), 0);
    close_slab(w).expect("CloseSlab");
    assert!(closed(w), "the market closes");
    all
}

/// GH#654: a ledger created on an empty fund, then fee income. The income is creator-class
/// value: a Live tag 57 takes part of it, tag 41 the rest after the resolve, and the market
/// closes. Control: the same world without the ledger pays exactly the same amounts.
#[test]
fn gh_654_fee_income_with_no_units_is_paid_to_the_creator() {
    let mut paid = [(0u128, 0u128); 2];
    for (k, unitised) in [false, true].into_iter().enumerate() {
        let mut w = P3::new();
        plant_pre_freeze_wallet_authority(&mut w); // authfreeze-d5d3ee7: pre-freeze creator-held authority
        if unitised {
            init_units(&mut w).expect("116 on an empty fund");
        }
        set_maintenance_fee(&mut w, MFEE);
        let (t, p) = fee_trader(&mut w, 20_000);
        let fees = budget(&w);
        assert!(fees >= percolator_prog::p4_rescue_ins::INS_UNITS_GENESIS_MIN_ATOMS, "vacuity: {fees}");
        if unitised {
            assert_eq!(units(&w).unwrap().units_total, 0, "fees mint no units");
        }
        let (d57, r) = withdraw_57(&mut w, 1_000, unitised);
        r.expect("Live tag 57");
        if unitised {
            let u = units(&w).unwrap();
            assert_eq!((u.units_total, u.units_creator, u.units_stake), (fees - 1_000, fees - 1_000, 0), "genesis 1:1 to the creator, then 1,000 burned");
        }
        exit_and_resolve(&mut w, &t, p);
        let admin = w.env.admin.insecure_clone();
        let dest = w.token(admin.pubkey(), 0);
        paid[k] = (w.tok(&d57) as u128, pay_out_and_close(&mut w, admin.pubkey(), Some(&admin), dest));
        assert_eq!(paid[k].0 + paid[k].1, fees, "the creator gets every fee atom");
    }
    eprintln!("GH#654 fee income: no ledger {:?}, ledger {:?}", paid[0], paid[1]);
    assert_eq!(paid[0], paid[1], "the ledger changes nothing about who is paid");
}

/// GH#654: the unit holders exit in full while Live (U -> 0), then fees land. Nobody else acts.
#[test]
fn gh_654_fee_income_after_a_full_exit_is_paid_to_the_creator() {
    let mut w = P3::new();
    plant_pre_freeze_wallet_authority(&mut w); // authfreeze-d5d3ee7: pre-freeze creator-held authority
    top_up_9(&mut w, 1_000_000, false).expect("seed");
    init_units(&mut w).expect("116");
    let (d, r) = withdraw_57(&mut w, 1_000_000, true);
    r.expect("full Live exit");
    assert_eq!((w.tok(&d), units(&w).unwrap().units_total), (1_000_000, 0));
    set_maintenance_fee(&mut w, MFEE);
    let (t, p) = fee_trader(&mut w, 20_000);
    let fees = budget(&w);
    exit_and_resolve(&mut w, &t, p);
    let admin = w.env.admin.insecure_clone();
    let dest = w.token(admin.pubkey(), 0);
    assert_eq!(pay_out_and_close(&mut w, admin.pubkey(), Some(&admin), dest), fees);
    eprintln!("GH#654 full exit: creator seed 1,000,000 back Live, {fees} fee income after the resolve");
}

/// GH#654: CloseResolved credits the fee AFTER the resolve, below the W-1 minimum. No top-up can
/// come any more, so the dust is a genesis too and pays.
#[test]
fn gh_654_fee_credited_after_resolve_pays_even_below_the_genesis_minimum() {
    let mut w = P3::new();
    plant_pre_freeze_wallet_authority(&mut w); // authfreeze-d5d3ee7: pre-freeze creator-held authority
    init_units(&mut w).expect("116 on an empty fund");
    set_maintenance_fee(&mut w, MFEE);
    let (t, p) = w.trader(100_000_000);
    w.env.svm.warp_to_slot(10_000);
    w.env.svm.expire_blockhash();
    w.env.resolve();
    assert_eq!(budget(&w), 0);
    w.env.svm.expire_blockhash();
    w.env.close_resolved(&t, p);
    w.env.svm.expire_blockhash();
    w.env.close_portfolio_with_cu(&t, p);
    let fees = budget(&w);
    assert!(fees > 0 && fees < percolator_prog::p4_rescue_ins::INS_UNITS_GENESIS_MIN_ATOMS, "post-resolve dust: {fees}");
    let admin = w.env.admin.insecure_clone();
    let dest = w.token(admin.pubkey(), 0);
    assert_eq!(pay_out_and_close(&mut w, admin.pubkey(), Some(&admin), dest), fees);
    eprintln!("GH#654 CloseResolved: {fees} credited after the resolve, paid");
}

/// GH#654: a liquidation penalty (the PermissionlessCrank insurance delta) with no unit
/// outstanding pays the creator after the resolve.
#[test]
fn gh_654_liquidation_penalty_with_no_units_is_paid_to_the_creator() {
    TL_IM.with(|c| c.set(1_000));
    TL_LIQ_BPS.with(|c| c.set(50));
    let mut w = P3::new();
    plant_pre_freeze_wallet_authority(&mut w); // authfreeze-d5d3ee7: pre-freeze creator-held authority
    init_units(&mut w).expect("116 on an empty fund");
    let (lo, la) = w.trader(10_000_000);
    let (so, sa) = w.trader(150_000);
    w.env.trade_with_cu(&lo, la, &so, sa, U, PRICE, 0);
    // engine #431 S1(a): a solvent PARTIAL liquidation at unit A is refused (no vault LP here). The mark
    // stops at +14.7%: equity 3,000 is below the 50 bps fee, so no healthy partial exists and the engine
    // closes the short in full, which drains the whole long side (admitted); the fee still has capital
    // to come from (a bankrupt short would pay no penalty).
    MARK.with(|c| c.set(PRICE * 1_147 / 1_000));
    for _ in 0..20 {
        w.catch_up(&[sa], 5);
        if budget(&w) > 0 { break; }
    }
    let penalty = budget(&w);
    assert!(w.pos(sa).abs() < U, "the crank liquidated (part of) the short");
    assert!(penalty > 0 && units(&w).unwrap().units_total == 0, "the crank credited a penalty, no units: {penalty}");
    w.env.resolve();
    for _ in 0..3 {
        let s = w.slot() + 60;
        w.env.svm.warp_to_slot(s);
        for (k, p) in [(&so, sa), (&lo, la)] {
            if w.env.svm.get_account(&p).map_or(true, |a| a.data.is_empty()) { continue; }
            w.env.svm.expire_blockhash();
            w.env.close_resolved(k, p);
            let (pid, seq, ep) = w.env.portfolio_identity(p);
            let metas = vec![AccountMeta::new(k.pubkey(), true), AccountMeta::new(w.env.market, false), AccountMeta::new(p, false)];
            let _ = w.send(ProgInstruction::ClosePortfolio { portfolio_id: pid, expected_sequence: seq, position_epoch: ep }, metas, &[k]);
        }
    }
    assert_eq!(w.env.market_state().1.materialized_portfolio_count, 0);
    // CloseSlab burns the unbudgeted residue: the injected mint needs a supply to burn from.
    {
        use solana_sdk::program_pack::Pack;
        let mut a = w.env.svm.get_account(&w.env.mint).unwrap();
        let mut m = spl_token::state::Mint::unpack(&a.data).unwrap();
        m.supply = u64::MAX / 2;
        spl_token::state::Mint::pack(m, &mut a.data).unwrap();
        w.env.svm.set_account(w.env.mint, a).unwrap();
    }
    let admin = w.env.admin.insecure_clone();
    let dest = w.token(admin.pubkey(), 0);
    assert_eq!(pay_out_and_close(&mut w, admin.pubkey(), Some(&admin), dest), penalty);
    eprintln!("GH#654 liquidation: penalty {penalty} paid to the creator");
}

/// GH#654, stake-class payee: a FEE_ONLY pool bound and burned, a third party's tag 116, fee
/// income. Tag 41 pays it all into the pool vault as creator-class value (booked in
/// `creator_paid_to_stake_atoms`), and the market closes. afr4: the module key must sign tag 41, so
/// the payout is stake tag 29's signed CPI (a third party's unsigned tag 41 is refused, 6); stake
/// 08ed28db passes the units ledger on this unitised FEE_ONLY market (before: wrapper 116 for ever).
#[test]
fn gh_654_fee_income_with_no_units_reaches_the_bound_stake_pool() {
    let mut w = P3::new();
    set_maintenance_fee(&mut w, MFEE);
    let p = craft_pool(&mut w, 2, 1);
    bind_and_burn(&mut w, &p);
    init_units(&mut w).expect("116 after the bind, empty fund");
    let (t, tp) = fee_trader(&mut w, 20_000);
    let fees = budget(&w);
    exit_and_resolve(&mut w, &t, tp);
    let ledger = units_pda(&w);
    let all = budget(&w);
    let metas = vec![
        AccountMeta::new_readonly(p.vault_auth, false),
        AccountMeta::new(w.env.market, false),
        AccountMeta::new(p.vault, false),
        AccountMeta::new(w.env.vault, false),
        AccountMeta::new_readonly(w.env.vault_authority, false),
        AccountMeta::new_readonly(spl_token::ID, false),
        AccountMeta::new(ledger, false),
    ];
    let r = w.send(ProgInstruction::WithdrawInsurance { amount: all }, metas, &[]);
    assert!(r.as_ref().err().map_or(false, |e| e.contains("Custom(6)")), "afr4: unsigned tag 41 naming vault_auth refused: {r:?}");
    let creator = w.token(w.env.admin.pubkey(), 0);
    stake_29(&mut w, &p, all as u64, creator).expect("stake tag 29 (signed tag 41 CPI with the units ledger)");
    let u = units(&w).unwrap();
    assert_eq!((w.tok(&p.vault) as u128, u.creator_paid_to_stake_atoms, u.units_total), (fees, fees, 0));
    close_slab(&mut w).expect("CloseSlab");
    assert!(closed(&w));
    eprintln!("GH#654 FEE_ONLY: pool vault got {fees}, creator_paid_to_stake {fees}");
}

/// GH#654, W-1: Live fee income below the minimum has no owner yet. A top-up that leaves the
/// reading short of the minimum is refused; one that reaches it exactly is the genesis, 1:1, with
/// the income as creator units. W-1's invariant (no units below the minimum) holds throughout.
/// At or above the minimum the income is already a genesis, and a 1e6 top-up mints 1:1 on top.
#[test]
fn gh_654_live_dust_waits_for_the_genesis_minimum() {
    let min = percolator_prog::p4_rescue_ins::INS_UNITS_GENESIS_MIN_ATOMS;
    let mut w = P3::new();
    plant_pre_freeze_wallet_authority(&mut w); // authfreeze-d5d3ee7: pre-freeze creator-held authority
    init_units(&mut w).expect("116 on an empty fund");
    set_maintenance_fee(&mut w, MFEE);
    let (t, p) = fee_trader(&mut w, 10_000);
    let dust = budget(&w);
    assert!(dust > 0 && dust < min, "{dust}");
    let (_, r) = withdraw_57(&mut w, 1, true);
    assert!(has(&r, INS_REFUSED), "Live dust has no owner yet: {r:?}");
    let short = (min - dust - 1) as u64;
    assert!(has(&top_up_9(&mut w, short, true), INS_REFUSED), "W-1: reading + {short} is below the minimum");
    top_up_9(&mut w, (min - dust) as u64, true).expect("reading + top-up = the minimum: genesis");
    let u = units(&w).unwrap();
    assert_eq!((u.units_total, u.units_creator, u.snap_insurance_mint_atoms), (min, min, min), "1:1");
    exit_and_resolve(&mut w, &t, p);
    let admin = w.env.admin.insecure_clone();
    let dest = w.token(admin.pubkey(), 0);
    assert_eq!(pay_out_and_close(&mut w, admin.pubkey(), Some(&admin), dest), min);
    let mut w = P3::new();
    plant_pre_freeze_wallet_authority(&mut w); // authfreeze-d5d3ee7: pre-freeze creator-held authority
    init_units(&mut w).expect("116 on an empty fund");
    set_maintenance_fee(&mut w, MFEE);
    let (t, p) = fee_trader(&mut w, 20_000);
    let fees = budget(&w);
    top_up_9(&mut w, 1_000_000, true).expect("1e6 top-up");
    let u = units(&w).unwrap();
    assert_eq!((u.units_total, u.units_creator), (fees + 1_000_000, fees + 1_000_000), "1:1 on top");
    exit_and_resolve(&mut w, &t, p);
    let admin = w.env.admin.insecure_clone();
    let dest = w.token(admin.pubkey(), 0);
    assert_eq!(pay_out_and_close(&mut w, admin.pubkey(), Some(&admin), dest), fees + 1_000_000);
    eprintln!("GH#654 W-1: dust {dust} + {} paid {min}; income {fees} + 1e6 paid", min - dust);
}

/// GH#654, stake class: a FIRST_LOSS pool whose first deposit creates the ledger on an empty fund
/// (stake CPIs tag 116), then fee income at U == 0, then the permissionless stake Sync. The fees
/// stay creator class, the stakers' units are worth exactly their top-up, and stake's own count
/// of the minted units matches (the Sync succeeds). Both with income above the W-1 minimum and
/// with dust below it (the Sync's top-up then completes the genesis).
#[test]
fn gh_654_first_loss_sync_with_no_units_keeps_the_fees_creator_class() {
    for to_slot in [20_000u64, 10_000] {
        let mut w = P3::new();
        set_maintenance_fee(&mut w, MFEE);
        let p = craft_pool(&mut w, 1, 1);
        bind_and_burn(&mut w, &p);
        let a = staker(&mut w, &p, 4_000_000);
        stake_deposit(&mut w, &p, &a, 4_000_000, Some(CONSENT)).expect("first deposit creates the ledger");
        assert_eq!(units(&w).unwrap().units_total, 0, "genesis 0 on the empty fund");
        let _trader = fee_trader(&mut w, to_slot);
        let fees = budget(&w);
        stake_sync(&mut w, &p).expect("sync: stake's minted == expected count holds");
        let topup = budget(&w) - fees;
        let u = units(&w).unwrap();
        let (_, deployed, _) = pool_view(&w, &p);
        assert!(topup > 0, "vacuity: the sync deployed");
        assert_eq!((u.units_creator, u.units_stake), (fees, topup), "fees -> creator 1:1, stake mints its top-up");
        assert_eq!(deployed as u128, topup, "the stakers own their top-up, not the fees");
        eprintln!("GH#654 FIRST_LOSS sync: fees {fees} creator units {}, top-up {topup} stake units {}", u.units_creator, u.units_stake);
    }
}

/// Trader withdrawal (tag 4) to a fresh token account.
fn trader_withdraw(w: &mut P3, k: &Keypair, p: Pubkey, amount: u128) -> Result<u64, String> {
    let dest = w.token(k.pubkey(), 0);
    let (pid, seq, _) = w.env.portfolio_identity(p);
    let (m, v, va) = (w.env.market, w.env.vault, w.env.vault_authority);
    w.send(
        ProgInstruction::Withdraw { portfolio_id: pid, expected_sequence: seq, amount },
        vec![
            AccountMeta::new(k.pubkey(), true),
            AccountMeta::new(m, false),
            AccountMeta::new(p, false),
            AccountMeta::new(dest, false),
            AccountMeta::new(v, false),
            AccountMeta::new_readonly(va, false),
            AccountMeta::new_readonly(spl_token::ID, false),
        ],
        &[k],
    )
}
/// FIRST_LOSS units market (creator seed 1,000,000; a staker deposits 4,000,000 and the sync
/// deploys 2,000,000 as stake units). A and B open 1 unit at 10x; the auth mark doubles while only
/// C (no position) is cranked, so B is touched late and bankrupt and the asset-0 insurance pays its
/// deficit. The admin shuts asset 0 down and A forfeits her leg (tag 43) with her gain unsettled,
/// so the insured spend has no claimant; all withdraw, the market resolves, CloseResolved and
/// tag 8 close every account, and the lapsed loss-domain bucket is expired (tag 89). Returns the
/// world and the pool, every account closed.
///
/// engfix5 (C-15, percolator #438): A used to convert her PnL in Live instead. That convert burned
/// the face the insurance had paid for, which is what left the claim-free residual. The insurance
/// now backs A's claim and the convert is paid in full (residual 1 atom), so the world makes the
/// insured spend claim-free the way that still does: the claim is forfeited.
fn bad_debt_resolved_world() -> (P3, Pool) {
    TL_IM.with(|c| c.set(1_000));
    let mut w = P3::new();
    top_up_9(&mut w, 1_000_000, false).expect("creator seed");
    init_units(&mut w).expect("116");
    let p = craft_pool(&mut w, 1, 1);
    bind_and_burn(&mut w, &p);
    let s = staker(&mut w, &p, 4_000_000);
    stake_deposit(&mut w, &p, &s, 4_000_000, Some(CONSENT)).expect("deposit");
    stake_sync(&mut w, &p).expect("sync");
    let ins0 = w.env.market_state().1.insurance;
    let px = w.env.market_state().1.assets[0].effective_price;
    let (ka, pa) = w.trader(110_000);
    let (kb, pb) = w.trader(110_000);
    let (kc, pc) = w.trader(110_000);
    w.env.svm.expire_blockhash();
    w.env.try_trade_asset_with_cu(0, &ka, pa, &kb, pb, U, px, 0).expect("open");
    let admin = w.env.admin.insecure_clone();
    let target = 2 * PRICE;
    let step = |w: &mut P3, crank_b: bool| {
        let s = w.slot() + 1;
        w.env.svm.warp_to_slot(s);
        if w.env.market_state().1.mode == percolator::MarketModeV16::Live {
            w.env.push_auth_mark_for_asset_with_authority(0, &admin, s, target);
        }
        if crank_b {
            let _ = w.crank(pb);
        }
        let _ = w.crank(pc);
    };
    for _ in 0..2_000 {
        step(&mut w, false);
        if w.env.market_state().1.assets[0].effective_price == target {
            break;
        }
    }
    for _ in 0..3 {
        step(&mut w, true);
    }
    assert!(w.env.market_state().1.insurance < ins0, "the insurance paid B's deficit");
    assert_eq!(w.env.portfolio_state(pa).pnl, 0, "A's gain is still unsettled K/F");
    // SHUTDOWN needs a nonzero force-close delay.
    w.env.svm.expire_blockhash();
    w.env.configure_permissionless_resolve_with_cu(1_000_000, 1);
    {
        let data = w.env.svm.get_account(&w.env.market).unwrap().data;
        let (market_id, _) = state::read_asset_lifecycle_generation_preflight(&data, 0, false).unwrap();
        let authority_epoch = state::read_asset_control_sequences(&data, 0).unwrap().authority_epoch;
        let now_slot = w.slot();
        let m = w.env.market;
        w.send(
            ProgInstruction::UpdateAssetLifecycle {
                market_id,
                action: percolator_prog::processor::ASSET_ACTION_SHUTDOWN,
                asset_index: 0,
                authority_epoch,
                now_slot,
                initial_price: 0,
                max_init_fee: u128::MAX,
                insurance_authority: admin.pubkey().to_bytes(),
                insurance_operator: admin.pubkey().to_bytes(),
                backing_bucket_authority: admin.pubkey().to_bytes(),
                oracle_authority: admin.pubkey().to_bytes(),
            },
            vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(m, false)],
            &[&admin],
        )
        .expect("40 SHUTDOWN");
    }
    w.env.svm.expire_blockhash();
    w.env.forfeit_recovery_leg_with_cu(&ka, pa, 0, u128::MAX);
    assert_eq!(w.env.portfolio_state(pa).pnl, 0, "A forfeited her gain");
    for (k, tp) in [(&ka, pa), (&kb, pb), (&kc, pc)] {
        let mut amt = w.env.portfolio_state(tp).capital;
        while amt > 0 && trader_withdraw(&mut w, k, tp, amt).is_err() {
            amt = amt * 9 / 10;
        }
    }
    // The forfeited claim's insured backing waits in the loss-domain bucket until it lapses (as the
    // loser's capital always did); let it lapse and expire it (tag 89, permissionless) so the world
    // resolves with claim-free residual and no Fresh backing.
    let lapse = w.env.market_state().1.source_backing_buckets.iter().map(|b| b.expiry_slot).max().unwrap_or(0);
    if w.slot() <= lapse {
        w.env.svm.warp_to_slot(lapse + 1);
    }
    let m = w.env.market;
    for d in 0..2u16 {
        let _ = w.send(ProgInstruction::ExpireBackingBucket { domain: d }, vec![AccountMeta::new(m, false)], &[]);
    }
    assert_eq!(w.env.market_state().1.source_fresh_backing_total_num, 0, "no Fresh backing left");
    w.env.svm.expire_blockhash();
    w.env.resolve();
    let m = w.env.market;
    let nft = Pubkey::find_program_address(&[b"nft_registry", m.as_ref()], &w.env.program_id).0;
    for _ in 0..4 {
        for (k, tp) in [(&ka, pa), (&kb, pb), (&kc, pc)] {
            if w.env.svm.get_account(&tp).map_or(true, |a| a.data.is_empty() || a.lamports == 0) {
                continue;
            }
            let dest = w.token(k.pubkey(), 0);
            let _ = w.send(
                ProgInstruction::CloseResolved { fee_rate_per_slot: 0 },
                vec![
                    AccountMeta::new_readonly(k.pubkey(), false),
                    AccountMeta::new(m, false),
                    AccountMeta::new(tp, false),
                    AccountMeta::new(dest, false),
                    AccountMeta::new(w.env.vault, false),
                    AccountMeta::new_readonly(w.env.vault_authority, false),
                    AccountMeta::new_readonly(spl_token::ID, false),
                    AccountMeta::new_readonly(nft, false),
                ],
                &[],
            );
        }
        let s = w.slot() + 50;
        w.env.svm.warp_to_slot(s);
    }
    for (k, tp) in [(&ka, pa), (&kb, pb), (&kc, pc)] {
        let _ = w.close_portfolio_permissionless(tp, k.pubkey());
    }
    // LiteSVM fixture: this harness injects token balances without minting (the mint's supply
    // starts at 0), so CloseSlab's burn of the retired surplus (B's capital, which backed the
    // forfeited claim) would underflow the supply. Make the supply cover the vault. Token fixture
    // only; no program account is touched.
    {
        use solana_sdk::program_pack::Pack;
        let mint = w.env.mint;
        let mut acct = w.env.svm.get_account(&mint).unwrap();
        let mut mint_state = spl_token::state::Mint::unpack(&acct.data).unwrap();
        mint_state.supply = mint_state.supply.max(w.tok(&w.env.vault));
        spl_token::state::Mint::pack(mint_state, &mut acct.data).unwrap();
        w.env.svm.set_account(mint, acct).unwrap();
    }
    (w, p)
}

/// GH#654, bad debt: insurance spent on a bankruptcy while Live is claim-free residual once every
/// account is closed, and the terminal re-credit returns it. Tag 41 runs that re-credit before it
/// burns a unit, so the stake and creator classes share it pro rata whichever runs first: a
/// tag 41 of the budget as read beforehand (then one for the rest; afr4: stake tag 29's signed CPI,
/// the module key must sign), or CloseSlab's scan,
/// each followed by CloseSlab until the market closes. Before, a tag 41 first left the re-credit to
/// land with no unit outstanding: tag 41 116 and CloseSlab 21 forever without the genesis, the
/// whole re-credit as creator class with it.
#[test]
fn gh_654_bad_debt_recredit_is_shared_pro_rata_in_either_order() {
    let mut seen = Vec::new();
    for scan_first in [false, true] {
        let (mut w, p) = bad_debt_resolved_world();
        let g = w.env.market_state().1;
        assert_eq!(g.materialized_portfolio_count, 0, "every account closed");
        let residual = g.vault as i128 - g.c_tot as i128 - g.insurance as i128;
        assert!(residual > 0, "the bankruptcy left claim-free residual: {residual}");
        let v0 = w.tok(&p.vault);
        let u0 = units(&w).unwrap();
        if scan_first {
            close_slab(&mut w).expect("CloseSlab: the scan re-credits");
            assert!(!closed(&w));
        }
        let creator = w.token(w.env.admin.pubkey(), 0);
        for _ in 0..3 {
            let all = budget(&w);
            if all != 0 {
                // afr4: the module key must sign tag 41; stake tag 29 is its signed CPI (FIRST_LOSS: the units
                // ledger + the creator account; the creator's close-out share is forwarded to `creator`).
                stake_29(&mut w, &p, all as u64, creator).expect("stake tag 29 of the budget as read");
            }
            // 21 while budget remains (the rest of an unsigned settle read before the re-credit).
            let r = close_slab(&mut w);
            assert!(r.is_ok() || has(&r, 21), "CloseSlab: {r:?}");
            if closed(&w) {
                break;
            }
        }
        assert!(closed(&w), "the market closes");
        let paid = (w.tok(&p.vault) + w.tok(&creator) - v0) as u128;
        let creator = units(&w).unwrap().creator_paid_to_stake_atoms;
        eprintln!("GH#654 bad debt (scan first {scan_first}): residual {residual}, pool got {paid}, creator_paid_to_stake {creator}");
        let pro_rata = paid * u0.units_creator / u0.units_total;
        assert!(creator.abs_diff(pro_rata) <= 2, "creator class {creator} vs pro rata {pro_rata}");
        seen.push((paid, creator));
    }
    assert_eq!(seen[0], seen[1], "same payout and creator share in either order");
}

