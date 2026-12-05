-- Grounded in qmoosa-pqc-hybrid-tls-tests (contracts/core/BaseDappContract.sol, contracts/interfaces/IBaseDapp.sol, test/BaseDappContract.t.sol, tests/reality_check_harness.py)
namespace LeanVerify
def qmoosa_pqc_hybrid_tls_testsUnitCostWei : Nat := 100000
def qmoosa_pqc_hybrid_tls_testsMaxCap : Nat := 10000
def qmoosa_pqc_hybrid_tls_testsDecimals : Nat := 18
inductive QmoosaPqcHybridTlsTestsErr where
  | ok | unauthorized | reentrancyDetected | zeroAddress | underpaid | capExceeded
  deriving Repr, DecidableEq
end LeanVerify
