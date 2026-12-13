//! gaudit order-C-6 Variant A: a market that ran CreateLpVault (74) + InitVaultLp (94) but whose bound vault never
//! took a funded deposit, then resolved, settled the bound LP (101) and closed its portfolio, is terminal-empty
//! (c_tot 0, portfolios 0, vault 0, shares 0, no dead-share floor). CloseSlab used to refuse the bound registry
//! (79 VaultLpBoundCannotClose, a copy of tag 80's refusal), stranding slab + registry rent for good. Now CloseSlab
//! drains the bound registry and the vault's `["vault_lp", market]` state PDA. Tag 80 still refuses a bound vault.
//! Harness from the gaudit reviewer (repro/order-C-6), Variant B (stake tail) is covered by
//! tests/stakepin_c1_admin_close_slab_tail.rs on prog#855.
#![cfg(not(kani))]
#![allow(dead_code, unused_imports, unused_variables, unused_mut, clippy::all)]

mod indep_harness;

use indep_harness::*;
use percolator_prog::{
    ix::Instruction as ProgInstruction,
    state,
};
use solana_sdk::{
    account::Account,
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    signature::{Keypair, Signer},
};

const PRICE: u64 = 1_000_000;
const U: u64 = 1_000_000;
const BOUND_COOLDOWN: u64 = percolator_prog::constants::MIN_BOUND_VAULT_REDEMPTION_COOLDOWN_SLOTS;

fn devnet_so() -> std::path::PathBuf {
    std::env::var_os("INDEP_WRAPPER_SO")
        .map(Into::into)
        .unwrap_or_else(|| {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("target/deploy/percolator_prog.so")
        })
}

fn raw(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend_from_slice(body);
    v
}

/// CreateLpVault (74) + InitVaultLp (94) with no deposit, resolve, settle the bound LP (101), close its portfolio:
/// terminal-empty. Returns (env, registry, vault_lp state PDA, authority_epoch, closer's dest token account).
fn c6_bound_terminal_empty() -> (V16CuEnv, Pubkey, Pubkey, u64, Pubkey) {
    std::env::set_var("INDEP_WRAPPER_SO", devnet_so());
    let params = V16CuMarketParams {
        max_portfolio_assets: 1,
        initial_price: PRICE,
        ..V16CuMarketParams::default()
    };
    let mut env = V16CuEnv::new_with_init_params(params);
    let matcher = Pubkey::new_from_array(
        percolator_prog::constants::CANONICAL_VAULT_LP_MATCHER_PROGRAM.to_bytes(),
    );
    env.svm
        .add_program(matcher, &std::fs::read(matcher_program_path()).expect("matcher so"));
    env.svm.warp_to_slot(10);
    env.configure_auth_mark_for_asset_as_admin(0, 10, PRICE);

    let pid = env.program_id;
    let market = env.market;
    let admin = env.admin.insecure_clone();
    let (registry, _) = state::derive_lp_vault_registry(&pid, &market);
    let (lp_mint, _) = state::derive_lp_vault_mint(&pid, &market);
    let ledger0 = state::derive_lp_backing_ledger(&pid, &market, 0).0;
    let ledger1 = state::derive_lp_backing_ledger(&pid, &market, 1).0;
    let state_pda = Pubkey::find_program_address(&[b"vault_lp", market.as_ref()], &pid).0;

    // 1. CreateLpVault (sets aux.lp_vault_registry_open = true) — ZERO senior deposits!
    env.send(
        ProgInstruction::CreateLpVault {
            fee_share_bps: 0,
            redemption_cooldown_slots: BOUND_COOLDOWN,
            oi_reservation_threshold_bps: 0,
            domain: 0,
        },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(market, false),
            AccountMeta::new(registry, false),
            AccountMeta::new(lp_mint, false),
            AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new_readonly(env.mint, false),
        ],
        &[&admin],
    )
    .expect("74 CreateLpVault");

    // 2. Bind Vault LP (InitVaultLp tag 94) — sets registry_vault_lp_bound = true.
    let lp_kp = Keypair::new();
    let lp = lp_kp.pubkey();
    env.svm
        .set_account(
            lp,
            Account {
                lamports: 1_000_000_000,
                data: vec![0; env.portfolio_account_len],
                owner: pid,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
    let ctx = Pubkey::new_unique();
    env.svm
        .set_account(
            ctx,
            Account {
                lamports: 1_000_000_000,
                data: vec![0; 320],
                owner: matcher,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
    let delegate = Pubkey::find_program_address(
        &[b"matcher", market.as_ref(), lp.as_ref(), registry.as_ref(), matcher.as_ref(), ctx.as_ref()],
        &pid,
    )
    .0;
    env.svm
        .set_account(
            delegate,
            Account {
                lamports: 1_000_000_000,
                data: vec![],
                owner: Pubkey::default(),
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
    env.svm.expire_blockhash();
    send_raw_tx(
        &mut env.svm,
        &env.payer.insecure_clone(),
        Instruction {
            program_id: pid,
            accounts: vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(market, false),
                AccountMeta::new(registry, false),
                AccountMeta::new(state_pda, false),
                AccountMeta::new(lp, true),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new(ledger0, false),
                AccountMeta::new(ledger1, false),
                AccountMeta::new_readonly(matcher, false),
                AccountMeta::new(ctx, false),
                AccountMeta::new_readonly(delegate, false),
            ],
            data: raw(94, &1_000u16.to_le_bytes()),
        },
        &[&admin, &lp_kp],
    )
    .expect("94 InitVaultLp");

    // 3. Resolve market & settle the empty bound vault LP (tag 101) -> market is 100% terminal-empty,
    //    vault = 0, c_tot = 0, materialized_portfolio_count = 0, total_lp_shares_outstanding = 0!
    env.svm.expire_blockhash();
    env.send(
        ProgInstruction::ResolveMarket {
            asset_generation_frontier: 2,
            authority_epoch: 0,
        },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(market, false),
        ],
        &[&admin],
    )
    .expect("19 ResolveMarket");

    let j_dest = env.token_account_for_mint(env.mint, admin.pubkey(), 0);
    env.svm.expire_blockhash();
    send_raw_tx(
        &mut env.svm,
        &env.payer.insecure_clone(),
        Instruction {
            program_id: pid,
            accounts: vec![
                AccountMeta::new(env.payer.pubkey(), true),
                AccountMeta::new(market, false),
                AccountMeta::new_readonly(registry, false),
                AccountMeta::new(state_pda, false),
                AccountMeta::new(lp, false),
                AccountMeta::new(ledger0, false),
                AccountMeta::new_readonly(ledger1, false),
                AccountMeta::new(j_dest, false),
                AccountMeta::new(env.vault, false),
                AccountMeta::new_readonly(env.vault_authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            ],
            data: raw(101, &[0u8]),
        },
        &[],
    )
    .expect("101 VaultLpSettleResolved");

    // Close the empty resolved LP portfolio (materialized_portfolio_count -> 0)
    let closer = Keypair::new();
    env.ensure_signer_account(closer.pubkey());
    let (lp_id, lp_seq, lp_ep) = env.portfolio_identity(lp);
    env.svm.expire_blockhash();
    env.send(
        ProgInstruction::ClosePortfolio {
            portfolio_id: lp_id,
            expected_sequence: lp_seq,
            position_epoch: lp_ep,
        },
        vec![
            AccountMeta::new(closer.pubkey(), true),
            AccountMeta::new(market, false),
            AccountMeta::new(lp, false),
            AccountMeta::new(registry, false),
        ],
        &[&closer],
    )
    .expect("ClosePortfolio on resolved LP");

    let (_, g) = env.market_state();
    let reg = state::read_lp_vault_registry(&env.svm.get_account(&registry).unwrap().data).unwrap();
    assert_eq!(g.c_tot, 0);
    assert_eq!(g.materialized_portfolio_count, 0);
    assert_eq!(g.vault, 0);
    assert_eq!(reg.total_lp_shares_outstanding, 0);
    println!(
        "[C-6A] Market is 100% terminal-empty: mode={:?} c_tot={} portfolios={} vault={} lp_shares={}",
        g.mode, g.c_tot, g.materialized_portfolio_count, g.vault, reg.total_lp_shares_outstanding
    );

    let epoch = state::read_asset_control_sequences(&env.svm.get_account(&market).unwrap().data, 0)
        .unwrap()
        .authority_epoch;
    let dest = env.token_account_for_mint(env.mint, admin.pubkey(), 0);
    (env, registry, state_pda, epoch, dest)
}

#[test]
fn c6_a_bound_vault_never_funded_terminal_empty_close_slab_drains_registry_and_state() {
    let (mut env, registry, state_pda, epoch, dest) = c6_bound_terminal_empty();
    let pid = env.program_id;
    let market = env.market;
    let admin = env.admin.insecure_clone();
    let (lp_mint, _) = state::derive_lp_vault_mint(&pid, &market);
    // 4a. CloseLpVault (tag 80) still refuses a bound vault: Custom(79) VaultLpBoundCannotClose (unchanged).
    env.svm.expire_blockhash();
    let err80 = env
        .send(
            ProgInstruction::CloseLpVault,
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(market, false),
                AccountMeta::new(registry, false),
                AccountMeta::new_readonly(lp_mint, false),
            ],
            &[&admin],
        )
        .unwrap_err();
    println!("[C-6A] CloseLpVault (tag 80): {err80}");
    assert!(err80.contains("Custom(79)"), "expected Custom(79) VaultLpBoundCannotClose, got: {err80}");

    // 4b. CloseSlab (tag 13) WITHOUT registry fails with Custom(137) (CloseSlabAuxRentOpen)!
    env.svm.expire_blockhash();
    let err13_no_reg = env
        .send(
            ProgInstruction::CloseSlab {
                authority_epoch: epoch,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(market, false),
                AccountMeta::new(env.vault, false),
                AccountMeta::new_readonly(env.vault_authority, false),
                AccountMeta::new(dest, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[&admin],
        )
        .unwrap_err();
    println!("[C-6A] CloseSlab WITHOUT registry: {err13_no_reg}");
    assert!(
        err13_no_reg.contains("Custom(137)"),
        "expected Custom(137) CloseSlabAuxRentOpen, got: {err13_no_reg}"
    );

    // 4c. CloseSlab (tag 13) WITH the registry and the vault_lp state PDA: closes (was Custom(79)).
    let reg_rent = env.svm.get_account(&registry).unwrap().lamports;
    let state_rent = env.svm.get_account(&state_pda).unwrap().lamports;
    assert!(reg_rent > 0 && state_rent > 0);
    assert_eq!(env.svm.get_account(&state_pda).unwrap().owner, pid);
    let before = env.svm.get_account(&admin.pubkey()).unwrap().lamports;
    env.svm.expire_blockhash();
    let r = env.send(
        ProgInstruction::CloseSlab {
            authority_epoch: epoch,
        },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(market, false),
            AccountMeta::new(env.vault, false),
            AccountMeta::new_readonly(env.vault_authority, false),
            AccountMeta::new(dest, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(registry, false),
            AccountMeta::new(state_pda, false),
        ],
        &[&admin],
    );
    println!("[C-6A] CloseSlab WITH bound registry + vault_lp state: {r:?}");
    r.expect("order-C-6: terminal-empty market with a never-funded bound vault closes (base: Custom(79))");
    let m = env.svm.get_account(&market).unwrap();
    assert_eq!(m.data.len(), percolator_prog::constants::HEADER_LEN, "market tombstoned");
    assert_eq!(env.svm.get_account(&registry).map_or(0, |a| a.lamports), 0, "registry drained");
    assert_eq!(env.svm.get_account(&state_pda).map_or(0, |a| a.lamports), 0, "vault_lp state drained");
    let after = env.svm.get_account(&admin.pubkey()).unwrap().lamports;
    assert!(after >= before + reg_rent + state_rent, "registry + state rent went to the closer");
}

/// The vault_lp state PDA is optional: without it CloseSlab still closes (registry drained), the state rent stays.
#[test]
fn c6_a_bound_vault_close_slab_without_state_pda_still_closes() {
    let (mut env, registry, state_pda, epoch, dest) = c6_bound_terminal_empty();
    let admin = env.admin.insecure_clone();
    let market = env.market;
    env.svm.expire_blockhash();
    env.send(
        ProgInstruction::CloseSlab { authority_epoch: epoch },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(market, false),
            AccountMeta::new(env.vault, false),
            AccountMeta::new_readonly(env.vault_authority, false),
            AccountMeta::new(dest, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(registry, false),
        ],
        &[&admin],
    )
    .expect("bound registry alone closes");
    assert_eq!(env.svm.get_account(&registry).map_or(0, |a| a.lamports), 0);
    assert!(env.svm.get_account(&state_pda).unwrap().lamports > 0, "state PDA not passed: untouched");
}

#[test]
fn c6_a_control_unbound_registry_close_slab_succeeds() {
    assert_eq!(percolator_prog::error::PercolatorError::VaultLpBoundCannotClose as u32, 79);
    std::env::set_var("INDEP_WRAPPER_SO", devnet_so());
    let params = V16CuMarketParams { max_portfolio_assets: 1, initial_price: PRICE, ..V16CuMarketParams::default() };
    let mut env = V16CuEnv::new_with_init_params(params);
    env.svm.warp_to_slot(10);
    env.configure_auth_mark_for_asset_as_admin(0, 10, PRICE);
    let pid = env.program_id; let market = env.market; let admin = env.admin.insecure_clone();
    let (registry, _) = state::derive_lp_vault_registry(&pid, &market);
    let (lp_mint, _) = state::derive_lp_vault_mint(&pid, &market);
    env.send(ProgInstruction::CreateLpVault { fee_share_bps: 0, redemption_cooldown_slots: BOUND_COOLDOWN, oi_reservation_threshold_bps: 0, domain: 0 },
        vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(market, false), AccountMeta::new(registry, false), AccountMeta::new(lp_mint, false),
             AccountMeta::new_readonly(solana_sdk::system_program::ID, false), AccountMeta::new_readonly(spl_token::ID, false), AccountMeta::new_readonly(env.mint, false)],
        &[&admin]).expect("74");
    env.svm.expire_blockhash();
    env.send(ProgInstruction::ResolveMarket { asset_generation_frontier: 2, authority_epoch: 0 },
        vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(market, false)], &[&admin]).expect("19");
    let reg_lamports = env.svm.get_account(&registry).unwrap().lamports;
    let mkt_lamports = env.svm.get_account(&market).unwrap().lamports;
    let mkt_len = env.svm.get_account(&market).unwrap().data.len();
    let reg_len = env.svm.get_account(&registry).unwrap().data.len();
    println!("[CTRL] market len={mkt_len} lamports={mkt_lamports}; registry len={reg_len} lamports={reg_lamports}");
    let epoch = state::read_asset_control_sequences(&env.svm.get_account(&market).unwrap().data, 0).unwrap().authority_epoch;
    let dest = env.token_account_for_mint(env.mint, admin.pubkey(), 0);
    let before = env.svm.get_account(&admin.pubkey()).unwrap().lamports;
    env.svm.expire_blockhash();
    let r = env.send(ProgInstruction::CloseSlab { authority_epoch: epoch },
        vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(market, false), AccountMeta::new(env.vault, false),
             AccountMeta::new_readonly(env.vault_authority, false), AccountMeta::new(dest, false), AccountMeta::new_readonly(spl_token::ID, false),
             AccountMeta::new(registry, false)], &[&admin]);
    println!("[CTRL] CloseSlab unbound registry result: {r:?}");
    r.expect("control: CloseSlab on unbound empty registry must succeed");
    let after = env.svm.get_account(&admin.pubkey()).map(|a| a.lamports).unwrap_or(0);
    println!("[CTRL] admin lamports before={before} after={after} delta={}", after as i128 - before as i128);
    println!("[CTRL] registry lamports after={:?}", env.svm.get_account(&registry).map(|a| a.lamports));
}
