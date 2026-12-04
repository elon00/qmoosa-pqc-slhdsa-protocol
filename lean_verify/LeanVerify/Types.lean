-- Grounded in qmoosa-pqc-slhdsa-protocol (contracts/core/BaseDappContract.sol, contracts/interfaces/IBaseDapp.sol, test/BaseDappContract.t.sol, scripts/rea_inspector.py)
namespace LeanVerify
def qmoosa_pqc_slhdsa_protocolUnitCostWei : Nat := 100000
def qmoosa_pqc_slhdsa_protocolMaxCap : Nat := 10000
def qmoosa_pqc_slhdsa_protocolDecimals : Nat := 18
inductive QmoosaPqcSlhdsaProtocolErr where
  | ok | unauthorized | reentrancyDetected | zeroAddress | underpaid | capExceeded
  deriving Repr, DecidableEq
end LeanVerify
