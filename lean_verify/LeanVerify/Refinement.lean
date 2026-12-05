import LeanVerify.Correctness
namespace LeanVerify
def qmoosa_pqc_hybrid_tls_testsInit : ContractState :=
  { owner := 1, pendingOwner := 2, locked := 1, totalSupply := 0, senderBalance := 0 }
example : (qmoosa_pqc_hybrid_tls_testsMint qmoosa_pqc_hybrid_tls_testsInit 2 (2 * qmoosa_pqc_hybrid_tls_testsUnitCostWei)).isSome = true := by decide
example : qmoosa_pqc_hybrid_tls_testsMint { qmoosa_pqc_hybrid_tls_testsInit with locked := 2 } 1 qmoosa_pqc_hybrid_tls_testsUnitCostWei = none := by decide
example : qmoosa_pqc_hybrid_tls_testsAcceptOwner qmoosa_pqc_hybrid_tls_testsInit 0 = none := by decide
end LeanVerify
