import Lake
open Lake DSL

package «ecyc-sis» where
  moreLeanArgs := #["-DautoImplicit=false"]

@[default_target]
lean_lib «ECycSIS» where
  roots := #[`ECycSIS.ChamberUniqueness, `ECycSIS.TwoCycleSoundness,
             `ECycSIS.CollisionFiberCapacity, `ECycSIS.SliceLowerBound,
             `ECycSIS.RejectionUniformity,
             `ECycSIS.LatticeMuSig, `ECycSIS.ProtocolSafety]
