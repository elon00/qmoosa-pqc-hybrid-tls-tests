import LeanVerify.State
namespace LeanVerify
def qmoosa_pqc_hybrid_tls_testsMint (st : ContractState) (amount msgValue : Nat) : Option ContractState :=
  if st.locked != 1 then none
  else if amount = 0 then none
  else if msgValue < amount * qmoosa_pqc_hybrid_tls_testsUnitCostWei then none
  else if st.totalSupply + amount > qmoosa_pqc_hybrid_tls_testsMaxCap then none
  else some { st with
    totalSupply := st.totalSupply + amount,
    senderBalance := st.senderBalance + amount }

def qmoosa_pqc_hybrid_tls_testsAcceptOwner (st : ContractState) (caller : Nat) : Option ContractState :=
  if caller = 0 || caller != st.pendingOwner then none
  else some { st with owner := caller, pendingOwner := 0 }
end LeanVerify
