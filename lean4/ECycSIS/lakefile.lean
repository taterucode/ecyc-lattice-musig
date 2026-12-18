import Lake
open Lake DSL

package «ecyc-sis-r6» where
  moreLeanArgs := #["-DautoImplicit=false"]

@[default_target]
lean_lib «ECycSIS» where
  roots := #[`ECycSIS.LatticeMuSig, `ECycSIS.ProtocolSafety]
