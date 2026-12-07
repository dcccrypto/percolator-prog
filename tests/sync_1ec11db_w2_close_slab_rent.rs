#![cfg(not(kani))]
#![allow(dead_code, unused_imports, unused_variables, unused_mut)]
//! sync-1ec11db W2: after CloseSlab succeeds, can the market's aux PDAs still return their rent?
//!
//! Runs the REAL wrapper BPF (`P1_WRAPPER_SO`, default target/deploy/percolator_prog.so) in
//! LiteSVM (wrapper + SPL token only; no stake / nft / matcher program is needed).
//!
//! Aux PDA kinds that can exist on a market CloseSlab will accept (a market with no funded
//! LP-vault backing domain, so the dead-share floor does not apply):
//!   * InsuranceUnits  (tag 116, ["ins_units", market])
//!   * CreatorFeePayee (tag 125, ["creator_fee_payee", market, asset])
//!   * LpVaultRegistry (tag 74 CreateLpVault with NO deposit, ["lp_vault", market]); the only
//!     program instruction that returns its rent is CloseLpVault (tag 80), which reads the market
//!     config and therefore only works BEFORE CloseSlab (afterwards the market is a 16-byte
//!     tombstone).
//! Kinds that need a bound vault LP (VaultLpState / VaultLpExt tag 94, lev guard, bond
//! tranche / positions) or an external AMM pool (depth source) are not exercised here; see the
//! report: they are read-only conclusions.
//!
//! Assertion style: each PDA must either (a) make CloseSlab refuse while it is open, or
//! (b) be reclaimable after CloseSlab (lamports leave the PDA). A kind for which neither holds
//! is reported as "ORPHANED" and fails the test.
//!
//! F1 fix (fix/v22-close-slab-aux-rent-1206): asset 0's aux-rent marker records each PDA; CloseSlab
//! refuses with `CloseSlabAuxRentOpen` (Custom 137) unless the recorded PDAs are passed after
//! `[6]`, and then closes them to `admin_dest`. The per-kind tests pass the PDAs (outcome (b),
//! closed BY CloseSlab); `*_refused_without_aux_tail` pins outcome (a) for a caller that omits
//! them; the grief tests pin that a forged / read-only record cannot satisfy the marker.

mod indep_harness;

use indep_harness::*;
use percolator_prog::{ix::Instruction as ProgInstruction, state};
use solana_sdk::{
    instruction::AccountMeta,
    pubkey::Pubkey,
    signature::{Keypair, Signer},
};

const PRICE: u64 = 1_000_000;

fn wrapper_so() -> std::path::PathBuf {
    if let Some(p) = std::env::var_os("P1_WRAPPER_SO") {
        return p.into();
    }
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/deploy/percolator_prog.so")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    InsuranceUnits,
    CreatorFeePayee,
    LpVaultRegistry,
}

struct W {
    env: V16CuEnv,
    resolved: bool,
}

fn lamports(env: &V16CuEnv, k: &Pubkey) -> u64 {
    env.svm.get_account(k).map_or(0, |a| a.lamports)
}
fn program_owned_nonempty(env: &V16CuEnv, k: &Pubkey) -> bool {
    env.svm
        .get_account(k)
        .map_or(false, |a| a.owner == env.program_id && !a.data.is_empty() && a.lamports > 0)
}

impl W {
    fn new() -> Self {
        std::env::set_var("INDEP_WRAPPER_SO", wrapper_so());
        let mut env = V16CuEnv::new();
        env.svm.warp_to_slot(1);
        env.configure_auth_mark_for_asset_as_admin(0, 1, PRICE);
        W { env, resolved: false }
    }

    fn pda(&self, k: Kind) -> Pubkey {
        let (pid, m) = (&self.env.program_id, &self.env.market);
        match k {
            Kind::InsuranceUnits => state::derive_insurance_units(pid, m).0,
            Kind::CreatorFeePayee => state::derive_creator_fee_payee(pid, m, 0).0,
            Kind::LpVaultRegistry => state::derive_lp_vault_registry(pid, m).0,
        }
    }

    fn create(&mut self, k: Kind) -> Result<u64, String> {
        self.env.svm.expire_blockhash();
        let admin = self.env.admin.insecure_clone();
        let (market, pid) = (self.env.market, self.env.program_id);
        match k {
            Kind::InsuranceUnits => {
                let metas = vec![
                    AccountMeta::new(self.env.payer.pubkey(), true),
                    AccountMeta::new(market, false),
                    AccountMeta::new(self.pda(k), false),
                    AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                ];
                self.env.send(ProgInstruction::InitInsuranceUnits, metas, &[])
            }
            Kind::CreatorFeePayee => {
                let market_id = state::read_asset_lifecycle_generation_preflight(
                    &self.env.svm.get_account(&market).unwrap().data,
                    0,
                    false,
                )
                .unwrap()
                .0;
                let authority_epoch = self.env.control_sequences(0).authority_epoch;
                let metas = vec![
                    AccountMeta::new(admin.pubkey(), true),
                    AccountMeta::new(market, false),
                    AccountMeta::new(self.pda(k), false),
                    AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                ];
                self.env.send(
                    ProgInstruction::SetCreatorFeePayee {
                        asset_index: 0,
                        market_id,
                        payee: Pubkey::new_unique().to_bytes(),
                        authority_epoch,
                    },
                    metas,
                    &[&admin],
                )
            }
            Kind::LpVaultRegistry => {
                let lp_mint = state::derive_lp_vault_mint(&pid, &market).0;
                let metas = vec![
                    AccountMeta::new(admin.pubkey(), true),
                    AccountMeta::new(market, false),
                    AccountMeta::new(self.pda(k), false),
                    AccountMeta::new(lp_mint, false),
                    AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                    AccountMeta::new_readonly(spl_token::ID, false),
                    AccountMeta::new_readonly(self.env.mint, false),
                ];
                self.env.send(
                    ProgInstruction::CreateLpVault {
                        fee_share_bps: 0,
                        redemption_cooldown_slots: 0,
                        oi_reservation_threshold_bps: 0,
                        domain: 0,
                    },
                    metas,
                    &[&admin],
                )
            }
        }
    }

    /// The only program instruction that returns an aux PDA's rent: CloseLpVault (tag 80) for the
    /// registry. Returns None when the program has no close instruction for this kind.
    fn try_close(&mut self, k: Kind) -> Option<Result<u64, String>> {
        self.env.svm.expire_blockhash();
        let admin = self.env.admin.insecure_clone();
        match k {
            Kind::LpVaultRegistry => {
                let lp_mint = state::derive_lp_vault_mint(&self.env.program_id, &self.env.market).0;
                Some(self.close_lp_vault(true))
            }
            Kind::InsuranceUnits | Kind::CreatorFeePayee => None,
        }
    }

    /// Tag 80. `market_writable` = the F1 optional form that also clears asset 0's registry
    /// marker; read-only is the pre-F1 4-account wire (marker stays set).
    fn close_lp_vault(&mut self, market_writable: bool) -> Result<u64, String> {
        self.env.svm.expire_blockhash();
        let admin = self.env.admin.insecure_clone();
        let lp_mint = state::derive_lp_vault_mint(&self.env.program_id, &self.env.market).0;
        let market_meta = if market_writable {
            AccountMeta::new(self.env.market, false)
        } else {
            AccountMeta::new_readonly(self.env.market, false)
        };
        let metas = vec![
            AccountMeta::new(admin.pubkey(), true),
            market_meta,
            AccountMeta::new(self.pda(Kind::LpVaultRegistry), false),
            AccountMeta::new_readonly(lp_mint, false),
        ];
        self.env.send(ProgInstruction::CloseLpVault, metas, &[&admin])
    }

    fn resolve_and_close_slab(&mut self) -> Result<u64, String> {
        self.resolve_and_close_slab_with(&[])
    }

    fn resolve(&mut self) {
        if !self.resolved {
            self.env.svm.expire_blockhash();
            self.env.resolve();
            self.resolved = true;
        }
    }

    /// CloseSlab with `tail` (writable) appended after `[6]` (the F1 aux PDAs).
    fn resolve_and_close_slab_with(&mut self, tail: &[AccountMeta]) -> Result<u64, String> {
        self.resolve();
        self.close_slab_metas(tail)
    }

    fn close_slab_metas(&mut self, tail: &[AccountMeta]) -> Result<u64, String> {
        self.env.svm.expire_blockhash();
        let admin = self.env.admin.insecure_clone();
        let dest = self.env.token_account_for_mint(self.env.mint, admin.pubkey(), 0);
        let authority_epoch = self.env.control_sequences(0).authority_epoch;
        let metas = vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(self.env.market, false),
            AccountMeta::new(self.env.vault, false),
            AccountMeta::new_readonly(self.env.vault_authority, false),
            AccountMeta::new(dest, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(self.env.mint, false),
        ];
        let mut metas = metas;
        metas.extend_from_slice(tail);
        // authfreeze-d5d3ee7: every market is born stake-bound (asset-0 insurance keys = the stake vault_auth). A
        // market whose creator never created the pool passes its EMPTY derived pool address, so CloseSlab can see
        // there is no stake reader and closes the InsuranceUnits ledger (`stake_pool_provably_absent`).
        let (pool, _) = Pubkey::find_program_address(
            &[percolator_prog::constants::STAKE_POOL_SEED, self.env.market.as_ref()],
            &percolator_prog::constants::STAKE_PROGRAM_ID,
        );
        if self.env.svm.get_account(&pool).map_or(true, |a| a.data.is_empty()) {
            metas.push(AccountMeta::new_readonly(pool, false));
        }
        self.env.send(ProgInstruction::CloseSlab { authority_epoch }, metas, &[&admin])
    }

    fn aux_marker(&self) -> state::AuxRentMarker {
        let d = self.env.svm.get_account(&self.env.market).unwrap().data;
        state::aux_rent_marker(&state::read_asset_oracle_profile(&d, 0).unwrap())
    }

    fn market_is_tombstone(&self) -> bool {
        let d = self.env.svm.get_account(&self.env.market).unwrap().data;
        d.len() == percolator_prog::constants::HEADER_LEN
            && d[10] == percolator_prog::constants::KIND_CLOSED_MARKET
    }
}

/// Outcome per kind: Ok(note) when reclaimable or CloseSlab refused; Err(note) when orphaned.
fn run_kinds(kinds: &[Kind]) -> Vec<(Kind, Result<String, String>)> {
    let mut w = W::new();
    let mut created = Vec::new();
    for &k in kinds {
        let r = w.create(k);
        eprintln!("create {k:?}: {r:?}");
        r.unwrap_or_else(|e| panic!("create {k:?} must succeed on a closable market: {e}"));
        let pda = w.pda(k);
        assert!(program_owned_nonempty(&w.env, &pda), "{k:?} PDA exists");
        created.push((k, pda, lamports(&w.env, &pda)));
    }
    let tail: Vec<AccountMeta> = created.iter().map(|(_, pda, _)| AccountMeta::new(*pda, false)).collect();
    w.resolve();
    let admin_key = w.env.admin.pubkey();
    let admin_before = lamports(&w.env, &admin_key);
    let market_refund = lamports(&w.env, &w.env.market)
        - percolator_prog::constants::CLOSED_MARKET_TOMBSTONE_RENT_LAMPORTS;
    let vault_rent = lamports(&w.env, &w.env.vault);
    let close = w.close_slab_metas(&tail);
    eprintln!("CloseSlab with {kinds:?} open (aux PDAs passed): {close:?}");
    let mut out = Vec::new();
    // Every recorded aux PDA is passed, so CloseSlab MUST succeed (f1blind review: a refused
    // close here used to count as a pass, which would hide a regression).
    if let Err(e) = &close {
        panic!("CloseSlab with every recorded aux PDA passed must succeed for {kinds:?}: {e}");
    }
    assert!(w.market_is_tombstone(), "CloseSlab succeeded => tombstone");
    let aux_total: u64 = created.iter().map(|(_, _, lam)| *lam).sum();
    assert_eq!(
        lamports(&w.env, &admin_key) - admin_before,
        market_refund + vault_rent + aux_total,
        "admin_dest receives the market refund, the vault rent and every aux PDA's rent"
    );
    for (k, pda, lam) in created {
        if lamports(&w.env, &pda) == 0 {
            out.push((k, Ok(format!("closed by CloseSlab: {lam} lamports to admin_dest"))));
            continue;
        }
        let before = lamports(&w.env, &pda);
        let attempt = w.try_close(k);
        let after = lamports(&w.env, &pda);
        eprintln!("post-CloseSlab close attempt {k:?}: {attempt:?} lamports {before} -> {after}");
        if after < before {
            out.push((k, Ok(format!("reclaimed {} lamports after CloseSlab", before - after))));
        } else {
            let why = match attempt {
                None => "no program instruction closes this PDA".to_string(),
                Some(r) => format!("close attempt after CloseSlab failed: {r:?}"),
            };
            out.push((k, Err(format!("ORPHANED {before} lamports ({why})"))));
        }
    }
    out
}

fn assert_all_reclaimable(res: &[(Kind, Result<String, String>)]) {
    let bad: Vec<String> = res
        .iter()
        .filter_map(|(k, r)| r.as_ref().err().map(|e| format!("{k:?}: {e}")))
        .collect();
    for (k, r) in res {
        eprintln!("RESULT {k:?}: {r:?}");
    }
    assert!(
        bad.is_empty(),
        "CloseSlab succeeded while aux PDAs were open and nothing can return their rent: {bad:?}"
    );
}

#[test]
fn close_slab_then_reclaim_aux_pda_rent() {
    let res = run_kinds(&[Kind::InsuranceUnits, Kind::CreatorFeePayee, Kind::LpVaultRegistry]);
    assert_all_reclaimable(&res);
}

#[test]
fn insurance_units_rent_reclaimable_after_close_slab() {
    assert_all_reclaimable(&run_kinds(&[Kind::InsuranceUnits]));
}

#[test]
fn creator_fee_payee_rent_reclaimable_after_close_slab() {
    assert_all_reclaimable(&run_kinds(&[Kind::CreatorFeePayee]));
}

#[test]
fn lp_vault_registry_rent_reclaimable_after_close_slab() {
    assert_all_reclaimable(&run_kinds(&[Kind::LpVaultRegistry]));
}

/// Control: the registry's rent IS returned when the vault is closed BEFORE CloseSlab (tag 80).
#[test]
fn control_close_lp_vault_before_close_slab_returns_registry_rent() {
    let mut w = W::new();
    w.create(Kind::LpVaultRegistry).expect("74");
    let pda = w.pda(Kind::LpVaultRegistry);
    let lam = lamports(&w.env, &pda);
    assert!(lam > 0);
    let admin_before = lamports(&w.env, &w.env.admin.pubkey());
    w.try_close(Kind::LpVaultRegistry).unwrap().expect("tag 80 before CloseSlab");
    assert_eq!(lamports(&w.env, &pda), 0, "registry drained");
    assert_eq!(lamports(&w.env, &w.env.admin.pubkey()), admin_before + lam, "rent to admin");
    w.resolve_and_close_slab().expect("CloseSlab once the registry is closed");
    assert!(w.market_is_tombstone());
}

// ── F1 fix pins (fix/v22-close-slab-aux-rent-1206) ─────────────────────────────────────────────

fn assert_custom(r: &Result<u64, String>, code: u32, what: &str) {
    let e = r.as_ref().err().unwrap_or_else(|| panic!("{what}: expected Custom({code}), got Ok"));
    assert!(e.contains(&format!("Custom({code})")), "{what}: expected Custom({code}), got {e}");
}

/// Each kind sets asset 0's marker; a second tag 125 on the same PDA does not double-count.
#[test]
fn f1_marker_records_each_aux_pda_once() {
    let mut w = W::new();
    assert!(w.aux_marker().is_empty(), "fresh market: nothing recorded");
    w.create(Kind::InsuranceUnits).unwrap();
    w.create(Kind::CreatorFeePayee).unwrap();
    w.create(Kind::CreatorFeePayee).expect("tag 125 payee rotation (PDA already exists)");
    w.create(Kind::LpVaultRegistry).unwrap();
    assert_eq!(
        w.aux_marker(),
        state::AuxRentMarker {
            ins_units_open: true,
            lp_vault_registry_open: true,
            creator_fee_payee_open: 1,
        }
    );
}

/// Outcome (a): a caller that omits the recorded PDAs is refused with 137 and nothing moves;
/// the same close with the PDAs passed then succeeds and drains them.
#[test]
fn f1_close_slab_refused_without_aux_tail_then_closes_with_it() {
    let mut w = W::new();
    let kinds = [Kind::InsuranceUnits, Kind::CreatorFeePayee, Kind::LpVaultRegistry];
    for k in kinds {
        w.create(k).unwrap();
    }
    let pdas: Vec<(Pubkey, u64)> = kinds.iter().map(|k| (w.pda(*k), lamports(&w.env, &w.pda(*k)))).collect();
    let r = w.resolve_and_close_slab();
    assert_custom(&r, 137, "CloseSlab without the aux PDAs");
    assert!(!w.market_is_tombstone());
    for (pda, lam) in &pdas {
        assert_eq!(lamports(&w.env, pda), *lam, "refused close moves no rent");
    }
    // Two of three passed: still refused.
    let partial: Vec<AccountMeta> = pdas[..2].iter().map(|(p, _)| AccountMeta::new(*p, false)).collect();
    assert_custom(&w.close_slab_metas(&partial), 137, "CloseSlab with the registry missing");
    assert!(!w.market_is_tombstone());
    // All three, in a different order and with a duplicate: closes, each drained once.
    let mut tail: Vec<AccountMeta> = pdas.iter().rev().map(|(p, _)| AccountMeta::new(*p, false)).collect();
    tail.push(AccountMeta::new(pdas[1].0, false));
    w.close_slab_metas(&tail).expect("CloseSlab with every recorded PDA");
    assert!(w.market_is_tombstone());
    for (pda, _) in &pdas {
        assert_eq!(lamports(&w.env, pda), 0, "aux PDA drained by CloseSlab");
    }
}

/// Tag 80 with the pre-F1 read-only market leaves the registry marker set; CloseSlab then wants
/// the (now empty) registry PDA in its tail and accepts it.
#[test]
fn f1_registry_closed_by_read_only_tag80_needs_its_empty_pda_in_tail() {
    let mut w = W::new();
    w.create(Kind::LpVaultRegistry).unwrap();
    w.close_lp_vault(false).expect("tag 80, read-only market");
    let pda = w.pda(Kind::LpVaultRegistry);
    assert_eq!(lamports(&w.env, &pda), 0);
    assert!(w.aux_marker().lp_vault_registry_open, "read-only market: marker unchanged");
    assert_custom(&w.resolve_and_close_slab(), 137, "CloseSlab without the empty registry");
    w.close_slab_metas(&[AccountMeta::new(pda, false)])
        .expect("CloseSlab with the empty registry PDA");
    assert!(w.market_is_tombstone());
}

/// Tag 80 with the market writable clears the marker (control-test path).
#[test]
fn f1_writable_tag80_clears_registry_marker() {
    let mut w = W::new();
    w.create(Kind::LpVaultRegistry).unwrap();
    assert!(w.aux_marker().lp_vault_registry_open);
    w.close_lp_vault(true).expect("tag 80, writable market");
    assert!(w.aux_marker().is_empty());
}

/// Grief / forgery: a program-owned copy of the payee record at another address, or the real
/// PDA passed read-only, cannot satisfy the marker; a non-admin signer cannot close at all.
/// The real PDA keeps its rent in every refused case.
#[test]
fn f1_forged_or_read_only_payee_record_and_non_admin_refused() {
    let mut w = W::new();
    w.create(Kind::CreatorFeePayee).unwrap();
    let real = w.pda(Kind::CreatorFeePayee);
    let lam = lamports(&w.env, &real);
    let mut forged = w.env.svm.get_account(&real).unwrap();
    forged.lamports = lam;
    let forged_key = Pubkey::new_unique();
    w.env.svm.set_account(forged_key, forged).unwrap();
    w.resolve();
    assert_custom(
        &w.close_slab_metas(&[AccountMeta::new(forged_key, false)]),
        136,
        "forged payee record at a non-PDA address",
    );
    assert!(w.close_slab_metas(&[AccountMeta::new_readonly(real, false)]).is_err(), "read-only PDA");
    assert_eq!(lamports(&w.env, &real), lam);
    assert!(!w.market_is_tombstone());

    // Non-admin signer as admin_dest, with the real PDA: refused before any aux step.
    w.env.svm.expire_blockhash();
    let mallory = Keypair::new();
    w.env.svm.airdrop(&mallory.pubkey(), 1_000_000_000).unwrap();
    let dest = w.env.token_account_for_mint(w.env.mint, mallory.pubkey(), 0);
    let authority_epoch = w.env.control_sequences(0).authority_epoch;
    let metas = vec![
        AccountMeta::new(mallory.pubkey(), true),
        AccountMeta::new(w.env.market, false),
        AccountMeta::new(w.env.vault, false),
        AccountMeta::new_readonly(w.env.vault_authority, false),
        AccountMeta::new(dest, false),
        AccountMeta::new_readonly(spl_token::ID, false),
        AccountMeta::new(w.env.mint, false),
        AccountMeta::new(real, false),
    ];
    assert!(w.env.send(ProgInstruction::CloseSlab { authority_epoch }, metas, &[&mallory]).is_err());
    assert_eq!(lamports(&w.env, &real), lam);
    assert!(!w.market_is_tombstone());

    w.close_slab_metas(&[AccountMeta::new(real, false)]).expect("admin with the real PDA");
    assert_eq!(lamports(&w.env, &real), 0);
}

/// Stake-bound market WITH a pool (authfreeze-d5d3ee7: every market is born with asset-0 insurance_authority = its
/// stake-pool vault_auth; here the pool account exists, stake-owned): CloseSlab leaves the InsuranceUnits ledger in
/// place for percolator-stake's post-close read (`v5_read_units_closed`) and does not require it in the tail.
#[test]
fn f1_stake_bound_market_keeps_ins_units_ledger_after_close() {
    let mut w = W::new();
    w.create(Kind::InsuranceUnits).unwrap();
    let stake = percolator_prog::constants::STAKE_PROGRAM_ID;
    let (pool, _) = Pubkey::find_program_address(
        &[percolator_prog::constants::STAKE_POOL_SEED, w.env.market.as_ref()],
        &stake,
    );
    let (vault_auth, _) = Pubkey::find_program_address(
        &[percolator_prog::constants::STAKE_VAULT_AUTHORITY_SEED, pool.as_ref()],
        &stake,
    );
    let p0 = state::read_asset_oracle_profile(&w.env.svm.get_account(&w.env.market).unwrap().data, 0).unwrap();
    assert_eq!(p0.insurance_authority, vault_auth.to_bytes(), "born bound");
    // The pool exists (a stake-owned account at the pool PDA; CloseSlab only checks presence + owner here).
    w.env
        .svm
        .set_account(
            pool,
            solana_sdk::account::Account {
                lamports: 1_000_000_000,
                data: vec![1u8; 480],
                owner: stake,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();

    let ledger = w.pda(Kind::InsuranceUnits);
    let lam = lamports(&w.env, &ledger);
    w.resolve_and_close_slab().expect("stake-bound: CloseSlab does not require the ledger");
    assert!(w.market_is_tombstone());
    assert_eq!(lamports(&w.env, &ledger), lam, "ledger kept for the stake post-close read");
}

/// CU probe (prints `CUF1 <case> <cu>`): CloseSlab on a market with no aux PDA, and with each
/// kind passed. Run with `--nocapture` against base / head .so to compare.
#[test]
fn f1_cu_probe_close_slab() {
    let mut w = W::new();
    let cu = w.resolve_and_close_slab().expect("plain CloseSlab");
    eprintln!("CUF1 none {cu}");
    for (name, kinds) in [
        ("ins_units", vec![Kind::InsuranceUnits]),
        ("cfp", vec![Kind::CreatorFeePayee]),
        ("registry", vec![Kind::LpVaultRegistry]),
        ("all3", vec![Kind::InsuranceUnits, Kind::CreatorFeePayee, Kind::LpVaultRegistry]),
    ] {
        let mut w = W::new();
        for k in &kinds {
            w.create(*k).unwrap();
        }
        let tail: Vec<AccountMeta> = kinds.iter().map(|k| AccountMeta::new(w.pda(*k), false)).collect();
        let cu = w.resolve_and_close_slab_with(&tail).expect("CloseSlab with aux tail");
        eprintln!("CUF1 {name} {cu}");
    }
}

// ── f1blind review fixes (f1r2) ─────────────────────────────────────────────────────────────────

/// GRIEF pin (f1blind BLOCKER; red on 227505f1): after tag 80 with the read-only market the
/// registry marker stays set and the registry address is an empty system account. A third party
/// funds it. CloseSlab must still close: an account at the derived registry address that this
/// program does not own was already closed (a PDA is program-owned only while this program keeps
/// it alive), so it satisfies the marker and its lamports are NOT moved (they are not ours).
#[test]
fn f1r2_registry_refunded_by_third_party_does_not_block_close_slab() {
    let mut w = W::new();
    w.create(Kind::LpVaultRegistry).unwrap();
    w.close_lp_vault(false).expect("tag 80, read-only market");
    let pda = w.pda(Kind::LpVaultRegistry);
    assert_eq!(lamports(&w.env, &pda), 0);
    assert!(w.aux_marker().lp_vault_registry_open, "read-only market: marker unchanged");
    w.env.svm.airdrop(&pda, 1_000_000).unwrap();
    let a = w.env.svm.get_account(&pda).unwrap();
    assert_eq!(a.owner, solana_sdk::system_program::ID, "third-party funded => system-owned");
    w.resolve();
    // The address must still be shown: omitting it is the plain 137 refusal.
    assert_custom(&w.close_slab_metas(&[]), 137, "CloseSlab without the registry address");
    assert!(!w.market_is_tombstone());
    let admin_key = w.env.admin.pubkey();
    let admin_before = lamports(&w.env, &admin_key);
    let market_refund = lamports(&w.env, &w.env.market)
        - percolator_prog::constants::CLOSED_MARKET_TOMBSTONE_RENT_LAMPORTS;
    let vault_rent = lamports(&w.env, &w.env.vault);
    w.close_slab_metas(&[AccountMeta::new(pda, false)])
        .expect("CloseSlab with the third-party-funded (system-owned) registry address");
    assert!(w.market_is_tombstone());
    assert_eq!(lamports(&w.env, &pda), 1_000_000, "foreign-owned lamports are not moved");
    assert_eq!(
        lamports(&w.env, &admin_key) - admin_before,
        market_refund + vault_rent,
        "admin_dest gets the market refund and vault rent only"
    );
    // Read-only meta of the foreign account also works (nothing is written to it).
    let mut w2 = W::new();
    w2.create(Kind::LpVaultRegistry).unwrap();
    w2.close_lp_vault(false).unwrap();
    let pda2 = w2.pda(Kind::LpVaultRegistry);
    w2.env.svm.airdrop(&pda2, 1_000_000).unwrap();
    w2.resolve();
    w2.close_slab_metas(&[AccountMeta::new_readonly(pda2, false)])
        .expect("read-only foreign-owned registry address");
    assert!(w2.market_is_tombstone());
}

/// Defensive twin for InsuranceUnits: an account at the derived ledger address that this program
/// does not own counts as closed (no lamports moved). A program-owned ledger is still drained.
#[test]
fn f1r2_foreign_owned_ins_units_address_counts_as_closed() {
    let mut w = W::new();
    w.create(Kind::InsuranceUnits).unwrap();
    let pda = w.pda(Kind::InsuranceUnits);
    // Simulate the address being system-owned with lamports (closed + re-funded).
    w.env
        .svm
        .set_account(
            pda,
            solana_sdk::account::Account {
                lamports: 2_000_000,
                data: vec![],
                owner: solana_sdk::system_program::ID,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
    assert!(w.aux_marker().ins_units_open);
    w.resolve();
    assert_custom(&w.close_slab_metas(&[]), 137, "CloseSlab without the ledger address");
    w.close_slab_metas(&[AccountMeta::new(pda, false)]).expect("foreign-owned ledger address");
    assert!(w.market_is_tombstone());
    assert_eq!(lamports(&w.env, &pda), 2_000_000, "foreign-owned lamports are not moved");
}

/// CFP branch on asset index > 0: tag 125 for asset 1 bumps ASSET 0's marker (written through
/// `write_oracle_profile_to_view(.., 0, ..)`), CloseSlab refuses without it and drains it with it.
#[test]
fn f1r2_creator_fee_payee_on_asset1_recorded_and_closed() {
    let mut w = W::new();
    w.env.activate_asset(1, 2, PRICE);
    let admin = w.env.admin.insecure_clone();
    let market = w.env.market;
    let pda = state::derive_creator_fee_payee(&w.env.program_id, &market, 1).0;
    let market_id = state::read_asset_lifecycle_generation_preflight(
        &w.env.svm.get_account(&market).unwrap().data,
        1,
        false,
    )
    .unwrap()
    .0;
    let authority_epoch = w.env.control_sequences(1).authority_epoch;
    w.env.svm.expire_blockhash();
    w.env
        .send(
            ProgInstruction::SetCreatorFeePayee {
                asset_index: 1,
                market_id,
                payee: Pubkey::new_unique().to_bytes(),
                authority_epoch,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(market, false),
                AccountMeta::new(pda, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            ],
            &[&admin],
        )
        .expect("tag 125 for asset 1");
    assert!(program_owned_nonempty(&w.env, &pda));
    assert_eq!(
        w.aux_marker(),
        state::AuxRentMarker { ins_units_open: false, lp_vault_registry_open: false, creator_fee_payee_open: 1 },
        "asset-1 payee recorded in asset 0's marker"
    );
    let d = w.env.svm.get_account(&market).unwrap().data;
    let p1 = state::read_asset_oracle_profile(&d, 1).unwrap();
    assert!(state::aux_rent_marker(&p1).is_empty(), "asset 1's own bytes stay zero");
    let lam = lamports(&w.env, &pda);
    w.resolve();
    assert_custom(&w.close_slab_metas(&[]), 137, "CloseSlab without the asset-1 payee");
    let admin_before = lamports(&w.env, &admin.pubkey());
    let market_refund = lamports(&w.env, &market)
        - percolator_prog::constants::CLOSED_MARKET_TOMBSTONE_RENT_LAMPORTS;
    let vault_rent = lamports(&w.env, &w.env.vault);
    w.close_slab_metas(&[AccountMeta::new(pda, false)]).expect("CloseSlab with the asset-1 payee");
    assert!(w.market_is_tombstone());
    assert_eq!(lamports(&w.env, &pda), 0);
    assert_eq!(lamports(&w.env, &admin.pubkey()) - admin_before, market_refund + vault_rent + lam);
}

/// The marker lives in asset 0's `_padding2`; the oracle reconfigure / restart paths rebuild the
/// whole profile and must carry it across.
#[test]
fn f1r2_marker_survives_asset0_oracle_rebuilds() {
    let mut w = W::new();
    for k in [Kind::InsuranceUnits, Kind::CreatorFeePayee, Kind::LpVaultRegistry] {
        w.create(k).unwrap();
    }
    let m = w.aux_marker();
    assert!(!m.is_empty());
    w.env.svm.expire_blockhash();
    w.env.configure_auth_mark_for_asset_as_admin(0, 3, PRICE);
    assert_eq!(w.aux_marker(), m, "ConfigureAuthMark rebuild");
    w.env.svm.expire_blockhash();
    w.env.configure_ewma_mark_with_cu(4, PRICE, 10, 0);
    assert_eq!(w.aux_marker(), m, "ConfigureEwmaMark rebuild");
    // RestartAssetOracle (tag 69) from Recovery.
    {
        let mut a = w.env.svm.get_account(&w.env.market).unwrap();
        let profile = state::read_asset_oracle_profile(&a.data, 0).unwrap();
        let (cfg, mut group) = state::read_market(&a.data).unwrap();
        group.assets[0].lifecycle = percolator::AssetLifecycleV16::Recovery;
        state::write_market(&mut a.data, &cfg, &group).unwrap();
        state::write_asset_oracle_profile(&mut a.data, 0, &profile).unwrap();
        w.env.svm.set_account(w.env.market, a).unwrap();
    }
    w.env.svm.warp_to_slot(6);
    w.env.svm.expire_blockhash();
    let seq = w.env.control_sequences(0).oracle_observation + 1;
    let admin = w.env.admin.insecure_clone();
    let market_id = state::read_asset_lifecycle_generation_preflight(
        &w.env.svm.get_account(&w.env.market).unwrap().data,
        0,
        false,
    )
    .unwrap()
    .0;
    w.env
        .send(
            ProgInstruction::RestartAssetOracle {
                asset_index: 0,
                market_id,
                now_slot: 6,
                initial_price: PRICE,
                observation_sequence: seq,
            },
            vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(w.env.market, false)],
            &[&admin],
        )
        .expect("RestartAssetOracle must succeed for this pin to be meaningful");
    assert_eq!(w.aux_marker(), m, "RestartAssetOracle rebuild");
}

// ── v22(d5d3ee7) fronting round 2 (seat frr2, council veto 1) ────────────────────────────────

/// An outstanding insurance front must never lock CloseSlab: every terminal state carries F == 0
/// (Toly sweepResolvedDust). The engine sweeps at the terminal claim-free state and the CloseSlab
/// gate sweeps before asserting. The orphan front is injected into the engine's front counter of
/// the short-losers' source domain (the only hand-set field; it is what a cross-margin bankrupt
/// charged to another asset's insurance would leave) before resolve; CloseSlab must still close.
#[test]
fn frr2_close_slab_writes_off_orphan_front_instead_of_locking() {
    let mut w = W::new();
    {
        let mut acct = w.env.svm.get_account(&w.env.market).unwrap();
        {
            let (_cfg, mut group) = state::market_view_mut(&mut acct.data).unwrap();
            group.markets[0].engine.insurance_reservation_short.consumed_insurance_num =
                percolator::V16PodU128::new(12_345 * percolator::BOUND_SCALE);
            assert_eq!(group.market_fronted_insurance_total_atoms().unwrap(), 12_345);
        }
        w.env.svm.set_account(w.env.market, acct).unwrap();
    }
    w.resolve_and_close_slab()
        .expect("CloseSlab must write an uncollectible front off, not lock forever");
    assert!(w.market_is_tombstone());
}
