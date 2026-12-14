//! audit2/upstream exit cap: the trailing pricing accounts tag 76 needs on a Live vault with a
//! redemption cooldown ([8] market, [9] own ledger, [10] sibling ledger, bound: [11] vault_lp
//! state, [12] vault LP portfolio). Harmless when not needed (the handler ignores them).
#![allow(dead_code)]
use litesvm::LiteSVM;
use percolator_prog::state;
use solana_sdk::{instruction::AccountMeta, pubkey::Pubkey};

pub fn extra(svm: &LiteSVM, program_id: &Pubkey, registry: &Pubkey) -> Vec<AccountMeta> {
    let Some(acct) = svm.get_account(registry) else { return vec![] };
    let Ok(reg) = state::read_lp_vault_registry(&acct.data) else { return vec![] };
    let market = Pubkey::new_from_array(reg.market_group);
    let mut v = vec![
        AccountMeta::new_readonly(market, false),
        AccountMeta::new_readonly(state::derive_lp_backing_ledger(program_id, &market, reg.domain).0, false),
        AccountMeta::new_readonly(state::derive_lp_backing_ledger(program_id, &market, reg.domain ^ 1).0, false),
    ];
    if state::registry_vault_lp_bound(&reg).unwrap_or(false) {
        let vault_lp = Pubkey::find_program_address(
            &[percolator_prog::constants::VAULT_LP_STATE_SEED, market.as_ref()],
            program_id,
        )
        .0;
        v.push(AccountMeta::new_readonly(vault_lp, false));
        if let Some(a) = svm.get_account(&vault_lp) {
            if let Ok(st) = state::read_vault_lp_state(&a.data) {
                v.push(AccountMeta::new_readonly(Pubkey::new_from_array(st.lp_portfolio), false));
            }
        }
    }
    v
}
