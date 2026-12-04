import LeanVerify.Transitions
namespace LeanVerify
def qmoosa_pqc_slhdsa_protocolSupplySafe (st : ContractState) : Prop :=
  st.totalSupply <= qmoosa_pqc_slhdsa_protocolMaxCap ∧ st.senderBalance <= st.totalSupply
end LeanVerify
