import LeanVerify.Transitions
namespace LeanVerify
def qmoosa_pqc_hybrid_tls_testsSupplySafe (st : ContractState) : Prop :=
  st.totalSupply <= qmoosa_pqc_hybrid_tls_testsMaxCap ∧ st.senderBalance <= st.totalSupply
end LeanVerify
