// Lean compiler output
// Module: Ecyc.Model
// Imports: public import Init public meta import Init
#include <lean/lean.h>
#if defined(__clang__)
#pragma clang diagnostic ignored "-Wunused-parameter"
#pragma clang diagnostic ignored "-Wunused-label"
#elif defined(__GNUC__) && !defined(__CLANG__)
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wunused-label"
#pragma GCC diagnostic ignored "-Wunused-but-set-variable"
#endif
#ifdef __cplusplus
extern "C" {
#endif
uint8_t lean_nat_dec_eq(lean_object*, lean_object*);
lean_object* lean_obj_tag_nat(lean_object*);
uint8_t l_List_elem___at___00Lean_Meta_Occurrences_contains_spec__0(lean_object*, lean_object*);
lean_object* lean_nat_add(lean_object*, lean_object*);
uint8_t lean_nat_dec_lt(lean_object*, lean_object*);
lean_object* lean_nat_sub(lean_object*, lean_object*);
lean_object* l_List_appendTR___redArg(lean_object*, lean_object*);
LEAN_EXPORT uint8_t lp_ecyc_Ecyc_instDecidableEqBtcHeader_decEq(lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_instDecidableEqBtcHeader_decEq___boxed(lean_object*, lean_object*);
LEAN_EXPORT uint8_t lp_ecyc_Ecyc_instDecidableEqBtcHeader(lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_instDecidableEqBtcHeader___boxed(lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_ctorIdx___impl(lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_ctorIdx___impl___boxed(lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_ctorElim___redArg(lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_ctorElim(lean_object*, lean_object*, lean_object*, lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_ctorElim___boxed(lean_object*, lean_object*, lean_object*, lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_transfer_elim___redArg(lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_transfer_elim(lean_object*, lean_object*, lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_fundCustody_elim___redArg(lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_fundCustody_elim(lean_object*, lean_object*, lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_settle_elim___redArg(lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_settle_elim(lean_object*, lean_object*, lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_forcedExit_elim___redArg(lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_forcedExit_elim(lean_object*, lean_object*, lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_pegOut_elim___redArg(lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_pegOut_elim(lean_object*, lean_object*, lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_btcCheckpoint_elim___redArg(lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_btcCheckpoint_elim(lean_object*, lean_object*, lean_object*, lean_object*);
LEAN_EXPORT uint8_t lp_ecyc_Ecyc_instDecidableEqTx_decEq(lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_instDecidableEqTx_decEq___boxed(lean_object*, lean_object*);
LEAN_EXPORT uint8_t lp_ecyc_Ecyc_instDecidableEqTx(lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_instDecidableEqTx___boxed(lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_TxFee;
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_DustSats;
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_txid(lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_txid___boxed(lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_updBal(lean_object*, lean_object*, lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_updBal___boxed(lean_object*, lean_object*, lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_anchorValid___lam__0(lean_object*, lean_object*, lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_anchorValid___lam__0___boxed(lean_object*, lean_object*, lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_anchorValid(lean_object*, lean_object*, lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_anchorValid___boxed(lean_object*, lean_object*, lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_checkAnchor(lean_object*, lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_applyCore(lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_apply(lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_genesisState___lam__0(lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_genesisState___lam__0___boxed(lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_genesisState___lam__1(lean_object*, lean_object*, lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_genesisState___lam__1___boxed(lean_object*, lean_object*, lean_object*);
static const lean_closure_object lp_ecyc_Ecyc_genesisState___closed__0_value = {.m_header = {.m_rc = 0, .m_cs_sz = sizeof(lean_closure_object) + sizeof(void*)*0, .m_other = 0, .m_tag = 245}, .m_fun = (void*)lp_ecyc_Ecyc_genesisState___lam__0___boxed, .m_arity = 1, .m_num_fixed = 0, .m_objs = {} };
static const lean_object* lp_ecyc_Ecyc_genesisState___closed__0 = (const lean_object*)&lp_ecyc_Ecyc_genesisState___closed__0_value;
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_genesisState(lean_object*);
LEAN_EXPORT uint8_t lp_ecyc_Ecyc_instDecidableEqBtcHeader_decEq(lean_object* v_x_1_, lean_object* v_x_2_){
_start:
{
lean_object* v_prev_3_; lean_object* v_hash_4_; uint8_t v_valid_5_; lean_object* v_prev_6_; lean_object* v_hash_7_; uint8_t v_valid_8_; uint8_t v___x_9_; 
v_prev_3_ = lean_ctor_get(v_x_1_, 0);
v_hash_4_ = lean_ctor_get(v_x_1_, 1);
v_valid_5_ = lean_ctor_get_uint8(v_x_1_, sizeof(void*)*2);
v_prev_6_ = lean_ctor_get(v_x_2_, 0);
v_hash_7_ = lean_ctor_get(v_x_2_, 1);
v_valid_8_ = lean_ctor_get_uint8(v_x_2_, sizeof(void*)*2);
v___x_9_ = lean_nat_dec_eq(v_prev_3_, v_prev_6_);
if (v___x_9_ == 0)
{
return v___x_9_;
}
else
{
uint8_t v___x_10_; 
v___x_10_ = lean_nat_dec_eq(v_hash_4_, v_hash_7_);
if (v___x_10_ == 0)
{
return v___x_10_;
}
else
{
if (v_valid_8_ == 0)
{
if (v_valid_5_ == 0)
{
return v___x_10_;
}
else
{
return v_valid_8_;
}
}
else
{
return v_valid_5_;
}
}
}
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_instDecidableEqBtcHeader_decEq___boxed(lean_object* v_x_11_, lean_object* v_x_12_){
_start:
{
uint8_t v_res_13_; lean_object* v_r_14_; 
v_res_13_ = lp_ecyc_Ecyc_instDecidableEqBtcHeader_decEq(v_x_11_, v_x_12_);
lean_dec_ref(v_x_12_);
lean_dec_ref(v_x_11_);
v_r_14_ = lean_box(v_res_13_);
return v_r_14_;
}
}
LEAN_EXPORT uint8_t lp_ecyc_Ecyc_instDecidableEqBtcHeader(lean_object* v_x_15_, lean_object* v_x_16_){
_start:
{
uint8_t v___x_17_; 
v___x_17_ = lp_ecyc_Ecyc_instDecidableEqBtcHeader_decEq(v_x_15_, v_x_16_);
return v___x_17_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_instDecidableEqBtcHeader___boxed(lean_object* v_x_18_, lean_object* v_x_19_){
_start:
{
uint8_t v_res_20_; lean_object* v_r_21_; 
v_res_20_ = lp_ecyc_Ecyc_instDecidableEqBtcHeader(v_x_18_, v_x_19_);
lean_dec_ref(v_x_19_);
lean_dec_ref(v_x_18_);
v_r_21_ = lean_box(v_res_20_);
return v_r_21_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_ctorIdx___impl(lean_object* v_x_22_){
_start:
{
lean_object* v___x_23_; 
v___x_23_ = lean_obj_tag_nat(v_x_22_);
return v___x_23_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_ctorIdx___impl___boxed(lean_object* v_x_24_){
_start:
{
lean_object* v_res_25_; 
v_res_25_ = lp_ecyc_Ecyc_Tx_ctorIdx___impl(v_x_24_);
lean_dec_ref(v_x_24_);
return v_res_25_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_ctorElim___redArg(lean_object* v_t_26_, lean_object* v_k_27_){
_start:
{
switch(lean_obj_tag(v_t_26_))
{
case 0:
{
lean_object* v_a_28_; lean_object* v_a_29_; lean_object* v_a_30_; lean_object* v_a_31_; lean_object* v___x_32_; 
v_a_28_ = lean_ctor_get(v_t_26_, 0);
lean_inc(v_a_28_);
v_a_29_ = lean_ctor_get(v_t_26_, 1);
lean_inc(v_a_29_);
v_a_30_ = lean_ctor_get(v_t_26_, 2);
lean_inc(v_a_30_);
v_a_31_ = lean_ctor_get(v_t_26_, 3);
lean_inc(v_a_31_);
lean_dec_ref_known(v_t_26_, 4);
v___x_32_ = lean_apply_4(v_k_27_, v_a_28_, v_a_29_, v_a_30_, v_a_31_);
return v___x_32_;
}
case 3:
{
lean_object* v_a_33_; lean_object* v_a_34_; lean_object* v_a_35_; lean_object* v___x_36_; 
v_a_33_ = lean_ctor_get(v_t_26_, 0);
lean_inc(v_a_33_);
v_a_34_ = lean_ctor_get(v_t_26_, 1);
lean_inc(v_a_34_);
v_a_35_ = lean_ctor_get(v_t_26_, 2);
lean_inc(v_a_35_);
lean_dec_ref_known(v_t_26_, 3);
v___x_36_ = lean_apply_3(v_k_27_, v_a_33_, v_a_34_, v_a_35_);
return v___x_36_;
}
case 4:
{
lean_object* v_a_37_; lean_object* v_a_38_; lean_object* v_a_39_; lean_object* v___x_40_; 
v_a_37_ = lean_ctor_get(v_t_26_, 0);
lean_inc(v_a_37_);
v_a_38_ = lean_ctor_get(v_t_26_, 1);
lean_inc(v_a_38_);
v_a_39_ = lean_ctor_get(v_t_26_, 2);
lean_inc(v_a_39_);
lean_dec_ref_known(v_t_26_, 3);
v___x_40_ = lean_apply_3(v_k_27_, v_a_37_, v_a_38_, v_a_39_);
return v___x_40_;
}
case 5:
{
lean_object* v_a_41_; lean_object* v_a_42_; lean_object* v_a_43_; lean_object* v___x_44_; 
v_a_41_ = lean_ctor_get(v_t_26_, 0);
lean_inc(v_a_41_);
v_a_42_ = lean_ctor_get(v_t_26_, 1);
lean_inc(v_a_42_);
v_a_43_ = lean_ctor_get(v_t_26_, 2);
lean_inc_ref(v_a_43_);
lean_dec_ref_known(v_t_26_, 3);
v___x_44_ = lean_apply_3(v_k_27_, v_a_41_, v_a_42_, v_a_43_);
return v___x_44_;
}
default: 
{
lean_object* v_a_45_; lean_object* v_a_46_; lean_object* v___x_47_; 
v_a_45_ = lean_ctor_get(v_t_26_, 0);
lean_inc(v_a_45_);
v_a_46_ = lean_ctor_get(v_t_26_, 1);
lean_inc(v_a_46_);
lean_dec_ref(v_t_26_);
v___x_47_ = lean_apply_2(v_k_27_, v_a_45_, v_a_46_);
return v___x_47_;
}
}
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_ctorElim(lean_object* v_motive_48_, lean_object* v_ctorIdx_49_, lean_object* v_t_50_, lean_object* v_h_51_, lean_object* v_k_52_){
_start:
{
lean_object* v___x_53_; 
v___x_53_ = lp_ecyc_Ecyc_Tx_ctorElim___redArg(v_t_50_, v_k_52_);
return v___x_53_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_ctorElim___boxed(lean_object* v_motive_54_, lean_object* v_ctorIdx_55_, lean_object* v_t_56_, lean_object* v_h_57_, lean_object* v_k_58_){
_start:
{
lean_object* v_res_59_; 
v_res_59_ = lp_ecyc_Ecyc_Tx_ctorElim(v_motive_54_, v_ctorIdx_55_, v_t_56_, v_h_57_, v_k_58_);
lean_dec(v_ctorIdx_55_);
return v_res_59_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_transfer_elim___redArg(lean_object* v_t_60_, lean_object* v_transfer_61_){
_start:
{
lean_object* v___x_62_; 
v___x_62_ = lp_ecyc_Ecyc_Tx_ctorElim___redArg(v_t_60_, v_transfer_61_);
return v___x_62_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_transfer_elim(lean_object* v_motive_63_, lean_object* v_t_64_, lean_object* v_h_65_, lean_object* v_transfer_66_){
_start:
{
lean_object* v___x_67_; 
v___x_67_ = lp_ecyc_Ecyc_Tx_ctorElim___redArg(v_t_64_, v_transfer_66_);
return v___x_67_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_fundCustody_elim___redArg(lean_object* v_t_68_, lean_object* v_fundCustody_69_){
_start:
{
lean_object* v___x_70_; 
v___x_70_ = lp_ecyc_Ecyc_Tx_ctorElim___redArg(v_t_68_, v_fundCustody_69_);
return v___x_70_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_fundCustody_elim(lean_object* v_motive_71_, lean_object* v_t_72_, lean_object* v_h_73_, lean_object* v_fundCustody_74_){
_start:
{
lean_object* v___x_75_; 
v___x_75_ = lp_ecyc_Ecyc_Tx_ctorElim___redArg(v_t_72_, v_fundCustody_74_);
return v___x_75_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_settle_elim___redArg(lean_object* v_t_76_, lean_object* v_settle_77_){
_start:
{
lean_object* v___x_78_; 
v___x_78_ = lp_ecyc_Ecyc_Tx_ctorElim___redArg(v_t_76_, v_settle_77_);
return v___x_78_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_settle_elim(lean_object* v_motive_79_, lean_object* v_t_80_, lean_object* v_h_81_, lean_object* v_settle_82_){
_start:
{
lean_object* v___x_83_; 
v___x_83_ = lp_ecyc_Ecyc_Tx_ctorElim___redArg(v_t_80_, v_settle_82_);
return v___x_83_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_forcedExit_elim___redArg(lean_object* v_t_84_, lean_object* v_forcedExit_85_){
_start:
{
lean_object* v___x_86_; 
v___x_86_ = lp_ecyc_Ecyc_Tx_ctorElim___redArg(v_t_84_, v_forcedExit_85_);
return v___x_86_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_forcedExit_elim(lean_object* v_motive_87_, lean_object* v_t_88_, lean_object* v_h_89_, lean_object* v_forcedExit_90_){
_start:
{
lean_object* v___x_91_; 
v___x_91_ = lp_ecyc_Ecyc_Tx_ctorElim___redArg(v_t_88_, v_forcedExit_90_);
return v___x_91_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_pegOut_elim___redArg(lean_object* v_t_92_, lean_object* v_pegOut_93_){
_start:
{
lean_object* v___x_94_; 
v___x_94_ = lp_ecyc_Ecyc_Tx_ctorElim___redArg(v_t_92_, v_pegOut_93_);
return v___x_94_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_pegOut_elim(lean_object* v_motive_95_, lean_object* v_t_96_, lean_object* v_h_97_, lean_object* v_pegOut_98_){
_start:
{
lean_object* v___x_99_; 
v___x_99_ = lp_ecyc_Ecyc_Tx_ctorElim___redArg(v_t_96_, v_pegOut_98_);
return v___x_99_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_btcCheckpoint_elim___redArg(lean_object* v_t_100_, lean_object* v_btcCheckpoint_101_){
_start:
{
lean_object* v___x_102_; 
v___x_102_ = lp_ecyc_Ecyc_Tx_ctorElim___redArg(v_t_100_, v_btcCheckpoint_101_);
return v___x_102_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_btcCheckpoint_elim(lean_object* v_motive_103_, lean_object* v_t_104_, lean_object* v_h_105_, lean_object* v_btcCheckpoint_106_){
_start:
{
lean_object* v___x_107_; 
v___x_107_ = lp_ecyc_Ecyc_Tx_ctorElim___redArg(v_t_104_, v_btcCheckpoint_106_);
return v___x_107_;
}
}
LEAN_EXPORT uint8_t lp_ecyc_Ecyc_instDecidableEqTx_decEq(lean_object* v_x_108_, lean_object* v_x_109_){
_start:
{
switch(lean_obj_tag(v_x_108_))
{
case 0:
{
if (lean_obj_tag(v_x_109_) == 0)
{
lean_object* v_a_110_; lean_object* v_a_111_; lean_object* v_a_112_; lean_object* v_a_113_; lean_object* v_a_114_; lean_object* v_a_115_; lean_object* v_a_116_; lean_object* v_a_117_; uint8_t v___x_118_; 
v_a_110_ = lean_ctor_get(v_x_108_, 0);
v_a_111_ = lean_ctor_get(v_x_108_, 1);
v_a_112_ = lean_ctor_get(v_x_108_, 2);
v_a_113_ = lean_ctor_get(v_x_108_, 3);
v_a_114_ = lean_ctor_get(v_x_109_, 0);
v_a_115_ = lean_ctor_get(v_x_109_, 1);
v_a_116_ = lean_ctor_get(v_x_109_, 2);
v_a_117_ = lean_ctor_get(v_x_109_, 3);
v___x_118_ = lean_nat_dec_eq(v_a_110_, v_a_114_);
if (v___x_118_ == 0)
{
return v___x_118_;
}
else
{
uint8_t v___x_119_; 
v___x_119_ = lean_nat_dec_eq(v_a_111_, v_a_115_);
if (v___x_119_ == 0)
{
return v___x_119_;
}
else
{
uint8_t v___x_120_; 
v___x_120_ = lean_nat_dec_eq(v_a_112_, v_a_116_);
if (v___x_120_ == 0)
{
return v___x_120_;
}
else
{
uint8_t v___x_121_; 
v___x_121_ = lean_nat_dec_eq(v_a_113_, v_a_117_);
return v___x_121_;
}
}
}
}
else
{
uint8_t v___x_122_; 
v___x_122_ = 0;
return v___x_122_;
}
}
case 1:
{
if (lean_obj_tag(v_x_109_) == 1)
{
lean_object* v_a_123_; lean_object* v_a_124_; lean_object* v_a_125_; lean_object* v_a_126_; uint8_t v___x_127_; 
v_a_123_ = lean_ctor_get(v_x_108_, 0);
v_a_124_ = lean_ctor_get(v_x_108_, 1);
v_a_125_ = lean_ctor_get(v_x_109_, 0);
v_a_126_ = lean_ctor_get(v_x_109_, 1);
v___x_127_ = lean_nat_dec_eq(v_a_123_, v_a_125_);
if (v___x_127_ == 0)
{
return v___x_127_;
}
else
{
uint8_t v___x_128_; 
v___x_128_ = lean_nat_dec_eq(v_a_124_, v_a_126_);
return v___x_128_;
}
}
else
{
uint8_t v___x_129_; 
v___x_129_ = 0;
return v___x_129_;
}
}
case 2:
{
if (lean_obj_tag(v_x_109_) == 2)
{
lean_object* v_a_130_; lean_object* v_a_131_; lean_object* v_a_132_; lean_object* v_a_133_; uint8_t v___x_134_; 
v_a_130_ = lean_ctor_get(v_x_108_, 0);
v_a_131_ = lean_ctor_get(v_x_108_, 1);
v_a_132_ = lean_ctor_get(v_x_109_, 0);
v_a_133_ = lean_ctor_get(v_x_109_, 1);
v___x_134_ = lean_nat_dec_eq(v_a_130_, v_a_132_);
if (v___x_134_ == 0)
{
return v___x_134_;
}
else
{
uint8_t v___x_135_; 
v___x_135_ = lean_nat_dec_eq(v_a_131_, v_a_133_);
return v___x_135_;
}
}
else
{
uint8_t v___x_136_; 
v___x_136_ = 0;
return v___x_136_;
}
}
case 3:
{
if (lean_obj_tag(v_x_109_) == 3)
{
lean_object* v_a_137_; lean_object* v_a_138_; lean_object* v_a_139_; lean_object* v_a_140_; lean_object* v_a_141_; lean_object* v_a_142_; uint8_t v___x_143_; 
v_a_137_ = lean_ctor_get(v_x_108_, 0);
v_a_138_ = lean_ctor_get(v_x_108_, 1);
v_a_139_ = lean_ctor_get(v_x_108_, 2);
v_a_140_ = lean_ctor_get(v_x_109_, 0);
v_a_141_ = lean_ctor_get(v_x_109_, 1);
v_a_142_ = lean_ctor_get(v_x_109_, 2);
v___x_143_ = lean_nat_dec_eq(v_a_137_, v_a_140_);
if (v___x_143_ == 0)
{
return v___x_143_;
}
else
{
uint8_t v___x_144_; 
v___x_144_ = lean_nat_dec_eq(v_a_138_, v_a_141_);
if (v___x_144_ == 0)
{
return v___x_144_;
}
else
{
uint8_t v___x_145_; 
v___x_145_ = lean_nat_dec_eq(v_a_139_, v_a_142_);
return v___x_145_;
}
}
}
else
{
uint8_t v___x_146_; 
v___x_146_ = 0;
return v___x_146_;
}
}
case 4:
{
if (lean_obj_tag(v_x_109_) == 4)
{
lean_object* v_a_147_; lean_object* v_a_148_; lean_object* v_a_149_; lean_object* v_a_150_; lean_object* v_a_151_; lean_object* v_a_152_; uint8_t v___x_153_; 
v_a_147_ = lean_ctor_get(v_x_108_, 0);
v_a_148_ = lean_ctor_get(v_x_108_, 1);
v_a_149_ = lean_ctor_get(v_x_108_, 2);
v_a_150_ = lean_ctor_get(v_x_109_, 0);
v_a_151_ = lean_ctor_get(v_x_109_, 1);
v_a_152_ = lean_ctor_get(v_x_109_, 2);
v___x_153_ = lean_nat_dec_eq(v_a_147_, v_a_150_);
if (v___x_153_ == 0)
{
return v___x_153_;
}
else
{
uint8_t v___x_154_; 
v___x_154_ = lean_nat_dec_eq(v_a_148_, v_a_151_);
if (v___x_154_ == 0)
{
return v___x_154_;
}
else
{
uint8_t v___x_155_; 
v___x_155_ = lean_nat_dec_eq(v_a_149_, v_a_152_);
return v___x_155_;
}
}
}
else
{
uint8_t v___x_156_; 
v___x_156_ = 0;
return v___x_156_;
}
}
default: 
{
if (lean_obj_tag(v_x_109_) == 5)
{
lean_object* v_a_157_; lean_object* v_a_158_; lean_object* v_a_159_; lean_object* v_a_160_; lean_object* v_a_161_; lean_object* v_a_162_; uint8_t v___x_163_; 
v_a_157_ = lean_ctor_get(v_x_108_, 0);
v_a_158_ = lean_ctor_get(v_x_108_, 1);
v_a_159_ = lean_ctor_get(v_x_108_, 2);
v_a_160_ = lean_ctor_get(v_x_109_, 0);
v_a_161_ = lean_ctor_get(v_x_109_, 1);
v_a_162_ = lean_ctor_get(v_x_109_, 2);
v___x_163_ = lean_nat_dec_eq(v_a_157_, v_a_160_);
if (v___x_163_ == 0)
{
return v___x_163_;
}
else
{
uint8_t v___x_164_; 
v___x_164_ = lean_nat_dec_eq(v_a_158_, v_a_161_);
if (v___x_164_ == 0)
{
return v___x_164_;
}
else
{
uint8_t v___x_165_; 
v___x_165_ = lp_ecyc_Ecyc_instDecidableEqBtcHeader_decEq(v_a_159_, v_a_162_);
return v___x_165_;
}
}
}
else
{
uint8_t v___x_166_; 
v___x_166_ = 0;
return v___x_166_;
}
}
}
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_instDecidableEqTx_decEq___boxed(lean_object* v_x_167_, lean_object* v_x_168_){
_start:
{
uint8_t v_res_169_; lean_object* v_r_170_; 
v_res_169_ = lp_ecyc_Ecyc_instDecidableEqTx_decEq(v_x_167_, v_x_168_);
lean_dec_ref(v_x_168_);
lean_dec_ref(v_x_167_);
v_r_170_ = lean_box(v_res_169_);
return v_r_170_;
}
}
LEAN_EXPORT uint8_t lp_ecyc_Ecyc_instDecidableEqTx(lean_object* v_x_171_, lean_object* v_x_172_){
_start:
{
uint8_t v___x_173_; 
v___x_173_ = lp_ecyc_Ecyc_instDecidableEqTx_decEq(v_x_171_, v_x_172_);
return v___x_173_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_instDecidableEqTx___boxed(lean_object* v_x_174_, lean_object* v_x_175_){
_start:
{
uint8_t v_res_176_; lean_object* v_r_177_; 
v_res_176_ = lp_ecyc_Ecyc_instDecidableEqTx(v_x_174_, v_x_175_);
lean_dec_ref(v_x_175_);
lean_dec_ref(v_x_174_);
v_r_177_ = lean_box(v_res_176_);
return v_r_177_;
}
}
static lean_object* _init_lp_ecyc_Ecyc_TxFee(void){
_start:
{
lean_object* v___x_178_; 
v___x_178_ = lean_unsigned_to_nat(500u);
return v___x_178_;
}
}
static lean_object* _init_lp_ecyc_Ecyc_DustSats(void){
_start:
{
lean_object* v___x_179_; 
v___x_179_ = lean_unsigned_to_nat(10000u);
return v___x_179_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_txid(lean_object* v_x_180_){
_start:
{
lean_object* v_a_181_; 
v_a_181_ = lean_ctor_get(v_x_180_, 0);
lean_inc(v_a_181_);
return v_a_181_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_Tx_txid___boxed(lean_object* v_x_182_){
_start:
{
lean_object* v_res_183_; 
v_res_183_ = lp_ecyc_Ecyc_Tx_txid(v_x_182_);
lean_dec_ref(v_x_182_);
return v_res_183_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_updBal(lean_object* v_m_184_, lean_object* v_a_185_, lean_object* v_v_186_, lean_object* v_x_187_){
_start:
{
uint8_t v___x_188_; 
v___x_188_ = lean_nat_dec_eq(v_x_187_, v_a_185_);
if (v___x_188_ == 0)
{
lean_object* v___x_189_; 
v___x_189_ = lean_apply_1(v_m_184_, v_x_187_);
return v___x_189_;
}
else
{
lean_dec(v_x_187_);
lean_dec_ref(v_m_184_);
lean_inc(v_v_186_);
return v_v_186_;
}
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_updBal___boxed(lean_object* v_m_190_, lean_object* v_a_191_, lean_object* v_v_192_, lean_object* v_x_193_){
_start:
{
lean_object* v_res_194_; 
v_res_194_ = lp_ecyc_Ecyc_updBal(v_m_190_, v_a_191_, v_v_192_, v_x_193_);
lean_dec(v_v_192_);
lean_dec(v_a_191_);
return v_res_194_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_anchorValid___lam__0(lean_object* v_claimed_195_, lean_object* v_headers_196_, lean_object* v_hdr_197_, lean_object* v_k_198_){
_start:
{
uint8_t v___x_199_; 
v___x_199_ = lean_nat_dec_eq(v_k_198_, v_claimed_195_);
if (v___x_199_ == 0)
{
lean_object* v___x_200_; 
lean_dec_ref(v_hdr_197_);
v___x_200_ = lean_apply_1(v_headers_196_, v_k_198_);
return v___x_200_;
}
else
{
lean_object* v___x_201_; 
lean_dec(v_k_198_);
lean_dec_ref(v_headers_196_);
v___x_201_ = lean_alloc_ctor(1, 1, 0);
lean_ctor_set(v___x_201_, 0, v_hdr_197_);
return v___x_201_;
}
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_anchorValid___lam__0___boxed(lean_object* v_claimed_202_, lean_object* v_headers_203_, lean_object* v_hdr_204_, lean_object* v_k_205_){
_start:
{
lean_object* v_res_206_; 
v_res_206_ = lp_ecyc_Ecyc_anchorValid___lam__0(v_claimed_202_, v_headers_203_, v_hdr_204_, v_k_205_);
lean_dec(v_claimed_202_);
return v_res_206_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_anchorValid(lean_object* v_s_207_, lean_object* v_claimed_208_, lean_object* v_hdr_209_, lean_object* v_parent_210_){
_start:
{
lean_object* v_prev_211_; uint8_t v_valid_212_; lean_object* v_hash_213_; uint8_t v___x_214_; 
v_prev_211_ = lean_ctor_get(v_hdr_209_, 0);
v_valid_212_ = lean_ctor_get_uint8(v_hdr_209_, sizeof(void*)*2);
v_hash_213_ = lean_ctor_get(v_parent_210_, 1);
v___x_214_ = lean_nat_dec_eq(v_prev_211_, v_hash_213_);
if (v___x_214_ == 0)
{
lean_object* v___x_215_; 
lean_dec_ref(v_hdr_209_);
lean_dec(v_claimed_208_);
lean_dec_ref(v_s_207_);
v___x_215_ = lean_box(0);
return v___x_215_;
}
else
{
if (v_valid_212_ == 0)
{
lean_object* v___x_216_; 
lean_dec_ref(v_hdr_209_);
lean_dec(v_claimed_208_);
lean_dec_ref(v_s_207_);
v___x_216_ = lean_box(0);
return v___x_216_;
}
else
{
lean_object* v_balances_217_; lean_object* v_applied_218_; lean_object* v_custody_219_; lean_object* v_supply_220_; lean_object* v_headers_221_; lean_object* v___x_223_; uint8_t v_isShared_224_; uint8_t v_isSharedCheck_230_; 
v_balances_217_ = lean_ctor_get(v_s_207_, 0);
v_applied_218_ = lean_ctor_get(v_s_207_, 1);
v_custody_219_ = lean_ctor_get(v_s_207_, 2);
v_supply_220_ = lean_ctor_get(v_s_207_, 3);
v_headers_221_ = lean_ctor_get(v_s_207_, 4);
v_isSharedCheck_230_ = !lean_is_exclusive(v_s_207_);
if (v_isSharedCheck_230_ == 0)
{
lean_object* v_unused_231_; 
v_unused_231_ = lean_ctor_get(v_s_207_, 5);
lean_dec(v_unused_231_);
v___x_223_ = v_s_207_;
v_isShared_224_ = v_isSharedCheck_230_;
goto v_resetjp_222_;
}
else
{
lean_inc(v_headers_221_);
lean_inc(v_supply_220_);
lean_inc(v_custody_219_);
lean_inc(v_applied_218_);
lean_inc(v_balances_217_);
lean_dec(v_s_207_);
v___x_223_ = lean_box(0);
v_isShared_224_ = v_isSharedCheck_230_;
goto v_resetjp_222_;
}
v_resetjp_222_:
{
lean_object* v___f_225_; lean_object* v___x_227_; 
lean_inc(v_claimed_208_);
v___f_225_ = lean_alloc_closure((void*)(lp_ecyc_Ecyc_anchorValid___lam__0___boxed), 4, 3);
lean_closure_set(v___f_225_, 0, v_claimed_208_);
lean_closure_set(v___f_225_, 1, v_headers_221_);
lean_closure_set(v___f_225_, 2, v_hdr_209_);
if (v_isShared_224_ == 0)
{
lean_ctor_set(v___x_223_, 5, v_claimed_208_);
lean_ctor_set(v___x_223_, 4, v___f_225_);
v___x_227_ = v___x_223_;
goto v_reusejp_226_;
}
else
{
lean_object* v_reuseFailAlloc_229_; 
v_reuseFailAlloc_229_ = lean_alloc_ctor(0, 6, 0);
lean_ctor_set(v_reuseFailAlloc_229_, 0, v_balances_217_);
lean_ctor_set(v_reuseFailAlloc_229_, 1, v_applied_218_);
lean_ctor_set(v_reuseFailAlloc_229_, 2, v_custody_219_);
lean_ctor_set(v_reuseFailAlloc_229_, 3, v_supply_220_);
lean_ctor_set(v_reuseFailAlloc_229_, 4, v___f_225_);
lean_ctor_set(v_reuseFailAlloc_229_, 5, v_claimed_208_);
v___x_227_ = v_reuseFailAlloc_229_;
goto v_reusejp_226_;
}
v_reusejp_226_:
{
lean_object* v___x_228_; 
v___x_228_ = lean_alloc_ctor(1, 1, 0);
lean_ctor_set(v___x_228_, 0, v___x_227_);
return v___x_228_;
}
}
}
}
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_anchorValid___boxed(lean_object* v_s_232_, lean_object* v_claimed_233_, lean_object* v_hdr_234_, lean_object* v_parent_235_){
_start:
{
lean_object* v_res_236_; 
v_res_236_ = lp_ecyc_Ecyc_anchorValid(v_s_232_, v_claimed_233_, v_hdr_234_, v_parent_235_);
lean_dec_ref(v_parent_235_);
return v_res_236_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_checkAnchor(lean_object* v_s_237_, lean_object* v_claimed_238_, lean_object* v_hdr_239_){
_start:
{
lean_object* v_headers_240_; lean_object* v___x_241_; lean_object* v___x_242_; lean_object* v___x_243_; 
v_headers_240_ = lean_ctor_get(v_s_237_, 4);
v___x_241_ = lean_unsigned_to_nat(1u);
v___x_242_ = lean_nat_sub(v_claimed_238_, v___x_241_);
lean_inc_ref(v_headers_240_);
v___x_243_ = lean_apply_1(v_headers_240_, v___x_242_);
if (lean_obj_tag(v___x_243_) == 0)
{
lean_object* v___x_244_; 
lean_dec_ref(v_hdr_239_);
lean_dec(v_claimed_238_);
lean_dec_ref(v_s_237_);
v___x_244_ = lean_box(0);
return v___x_244_;
}
else
{
lean_object* v_val_245_; lean_object* v___x_246_; 
v_val_245_ = lean_ctor_get(v___x_243_, 0);
lean_inc(v_val_245_);
lean_dec_ref_known(v___x_243_, 1);
v___x_246_ = lp_ecyc_Ecyc_anchorValid(v_s_237_, v_claimed_238_, v_hdr_239_, v_val_245_);
lean_dec(v_val_245_);
return v___x_246_;
}
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_applyCore(lean_object* v_x_247_, lean_object* v_x_248_){
_start:
{
switch(lean_obj_tag(v_x_248_))
{
case 0:
{
lean_object* v_a_249_; lean_object* v_a_250_; lean_object* v_a_251_; lean_object* v_balances_252_; lean_object* v_applied_253_; lean_object* v_custody_254_; lean_object* v_supply_255_; lean_object* v_headers_256_; lean_object* v_tip_257_; lean_object* v___x_259_; uint8_t v_isShared_260_; uint8_t v_isSharedCheck_280_; 
v_a_249_ = lean_ctor_get(v_x_248_, 1);
lean_inc(v_a_249_);
v_a_250_ = lean_ctor_get(v_x_248_, 2);
lean_inc(v_a_250_);
v_a_251_ = lean_ctor_get(v_x_248_, 3);
lean_inc(v_a_251_);
lean_dec_ref_known(v_x_248_, 4);
v_balances_252_ = lean_ctor_get(v_x_247_, 0);
v_applied_253_ = lean_ctor_get(v_x_247_, 1);
v_custody_254_ = lean_ctor_get(v_x_247_, 2);
v_supply_255_ = lean_ctor_get(v_x_247_, 3);
v_headers_256_ = lean_ctor_get(v_x_247_, 4);
v_tip_257_ = lean_ctor_get(v_x_247_, 5);
v_isSharedCheck_280_ = !lean_is_exclusive(v_x_247_);
if (v_isSharedCheck_280_ == 0)
{
v___x_259_ = v_x_247_;
v_isShared_260_ = v_isSharedCheck_280_;
goto v_resetjp_258_;
}
else
{
lean_inc(v_tip_257_);
lean_inc(v_headers_256_);
lean_inc(v_supply_255_);
lean_inc(v_custody_254_);
lean_inc(v_applied_253_);
lean_inc(v_balances_252_);
lean_dec(v_x_247_);
v___x_259_ = lean_box(0);
v_isShared_260_ = v_isSharedCheck_280_;
goto v_resetjp_258_;
}
v_resetjp_258_:
{
uint8_t v___x_261_; 
v___x_261_ = lean_nat_dec_eq(v_a_249_, v_custody_254_);
if (v___x_261_ == 0)
{
lean_object* v___x_262_; uint8_t v___x_263_; 
v___x_262_ = lean_unsigned_to_nat(0u);
v___x_263_ = lean_nat_dec_eq(v_a_251_, v___x_262_);
if (v___x_263_ == 0)
{
lean_object* v___x_264_; lean_object* v___x_265_; lean_object* v___x_266_; uint8_t v___x_267_; 
lean_inc_ref(v_balances_252_);
lean_inc(v_a_249_);
v___x_264_ = lean_apply_1(v_balances_252_, v_a_249_);
v___x_265_ = lean_unsigned_to_nat(500u);
v___x_266_ = lean_nat_add(v_a_251_, v___x_265_);
v___x_267_ = lean_nat_dec_lt(v___x_264_, v___x_266_);
if (v___x_267_ == 0)
{
lean_object* v___x_268_; lean_object* v___x_269_; lean_object* v___x_270_; lean_object* v___x_271_; lean_object* v___x_272_; lean_object* v___x_274_; 
v___x_268_ = lean_nat_sub(v___x_264_, v___x_266_);
lean_dec(v___x_266_);
lean_dec(v___x_264_);
lean_inc_ref(v_balances_252_);
v___x_269_ = lean_alloc_closure((void*)(lp_ecyc_Ecyc_updBal___boxed), 4, 3);
lean_closure_set(v___x_269_, 0, v_balances_252_);
lean_closure_set(v___x_269_, 1, v_a_249_);
lean_closure_set(v___x_269_, 2, v___x_268_);
lean_inc(v_a_250_);
v___x_270_ = lean_apply_1(v_balances_252_, v_a_250_);
v___x_271_ = lean_nat_add(v___x_270_, v_a_251_);
lean_dec(v_a_251_);
lean_dec(v___x_270_);
v___x_272_ = lean_alloc_closure((void*)(lp_ecyc_Ecyc_updBal___boxed), 4, 3);
lean_closure_set(v___x_272_, 0, v___x_269_);
lean_closure_set(v___x_272_, 1, v_a_250_);
lean_closure_set(v___x_272_, 2, v___x_271_);
if (v_isShared_260_ == 0)
{
lean_ctor_set(v___x_259_, 0, v___x_272_);
v___x_274_ = v___x_259_;
goto v_reusejp_273_;
}
else
{
lean_object* v_reuseFailAlloc_276_; 
v_reuseFailAlloc_276_ = lean_alloc_ctor(0, 6, 0);
lean_ctor_set(v_reuseFailAlloc_276_, 0, v___x_272_);
lean_ctor_set(v_reuseFailAlloc_276_, 1, v_applied_253_);
lean_ctor_set(v_reuseFailAlloc_276_, 2, v_custody_254_);
lean_ctor_set(v_reuseFailAlloc_276_, 3, v_supply_255_);
lean_ctor_set(v_reuseFailAlloc_276_, 4, v_headers_256_);
lean_ctor_set(v_reuseFailAlloc_276_, 5, v_tip_257_);
v___x_274_ = v_reuseFailAlloc_276_;
goto v_reusejp_273_;
}
v_reusejp_273_:
{
lean_object* v___x_275_; 
v___x_275_ = lean_alloc_ctor(1, 1, 0);
lean_ctor_set(v___x_275_, 0, v___x_274_);
return v___x_275_;
}
}
else
{
lean_object* v___x_277_; 
lean_dec(v___x_266_);
lean_dec(v___x_264_);
lean_del_object(v___x_259_);
lean_dec(v_tip_257_);
lean_dec_ref(v_headers_256_);
lean_dec(v_supply_255_);
lean_dec(v_custody_254_);
lean_dec(v_applied_253_);
lean_dec_ref(v_balances_252_);
lean_dec(v_a_251_);
lean_dec(v_a_250_);
lean_dec(v_a_249_);
v___x_277_ = lean_box(0);
return v___x_277_;
}
}
else
{
lean_object* v___x_278_; 
lean_del_object(v___x_259_);
lean_dec(v_tip_257_);
lean_dec_ref(v_headers_256_);
lean_dec(v_supply_255_);
lean_dec(v_custody_254_);
lean_dec(v_applied_253_);
lean_dec_ref(v_balances_252_);
lean_dec(v_a_251_);
lean_dec(v_a_250_);
lean_dec(v_a_249_);
v___x_278_ = lean_box(0);
return v___x_278_;
}
}
else
{
lean_object* v___x_279_; 
lean_del_object(v___x_259_);
lean_dec(v_tip_257_);
lean_dec_ref(v_headers_256_);
lean_dec(v_supply_255_);
lean_dec(v_custody_254_);
lean_dec(v_applied_253_);
lean_dec_ref(v_balances_252_);
lean_dec(v_a_251_);
lean_dec(v_a_250_);
lean_dec(v_a_249_);
v___x_279_ = lean_box(0);
return v___x_279_;
}
}
}
case 1:
{
lean_object* v_a_281_; lean_object* v_balances_282_; lean_object* v_applied_283_; lean_object* v_custody_284_; lean_object* v_supply_285_; lean_object* v_headers_286_; lean_object* v_tip_287_; lean_object* v___x_289_; uint8_t v_isShared_290_; uint8_t v_isSharedCheck_298_; 
v_a_281_ = lean_ctor_get(v_x_248_, 1);
lean_inc(v_a_281_);
lean_dec_ref_known(v_x_248_, 2);
v_balances_282_ = lean_ctor_get(v_x_247_, 0);
v_applied_283_ = lean_ctor_get(v_x_247_, 1);
v_custody_284_ = lean_ctor_get(v_x_247_, 2);
v_supply_285_ = lean_ctor_get(v_x_247_, 3);
v_headers_286_ = lean_ctor_get(v_x_247_, 4);
v_tip_287_ = lean_ctor_get(v_x_247_, 5);
v_isSharedCheck_298_ = !lean_is_exclusive(v_x_247_);
if (v_isSharedCheck_298_ == 0)
{
v___x_289_ = v_x_247_;
v_isShared_290_ = v_isSharedCheck_298_;
goto v_resetjp_288_;
}
else
{
lean_inc(v_tip_287_);
lean_inc(v_headers_286_);
lean_inc(v_supply_285_);
lean_inc(v_custody_284_);
lean_inc(v_applied_283_);
lean_inc(v_balances_282_);
lean_dec(v_x_247_);
v___x_289_ = lean_box(0);
v_isShared_290_ = v_isSharedCheck_298_;
goto v_resetjp_288_;
}
v_resetjp_288_:
{
lean_object* v___x_291_; lean_object* v___x_292_; lean_object* v___x_293_; lean_object* v___x_295_; 
lean_inc_ref(v_balances_282_);
lean_inc_n(v_custody_284_, 2);
v___x_291_ = lean_apply_1(v_balances_282_, v_custody_284_);
v___x_292_ = lean_nat_add(v___x_291_, v_a_281_);
lean_dec(v_a_281_);
lean_dec(v___x_291_);
v___x_293_ = lean_alloc_closure((void*)(lp_ecyc_Ecyc_updBal___boxed), 4, 3);
lean_closure_set(v___x_293_, 0, v_balances_282_);
lean_closure_set(v___x_293_, 1, v_custody_284_);
lean_closure_set(v___x_293_, 2, v___x_292_);
if (v_isShared_290_ == 0)
{
lean_ctor_set(v___x_289_, 0, v___x_293_);
v___x_295_ = v___x_289_;
goto v_reusejp_294_;
}
else
{
lean_object* v_reuseFailAlloc_297_; 
v_reuseFailAlloc_297_ = lean_alloc_ctor(0, 6, 0);
lean_ctor_set(v_reuseFailAlloc_297_, 0, v___x_293_);
lean_ctor_set(v_reuseFailAlloc_297_, 1, v_applied_283_);
lean_ctor_set(v_reuseFailAlloc_297_, 2, v_custody_284_);
lean_ctor_set(v_reuseFailAlloc_297_, 3, v_supply_285_);
lean_ctor_set(v_reuseFailAlloc_297_, 4, v_headers_286_);
lean_ctor_set(v_reuseFailAlloc_297_, 5, v_tip_287_);
v___x_295_ = v_reuseFailAlloc_297_;
goto v_reusejp_294_;
}
v_reusejp_294_:
{
lean_object* v___x_296_; 
v___x_296_ = lean_alloc_ctor(1, 1, 0);
lean_ctor_set(v___x_296_, 0, v___x_295_);
return v___x_296_;
}
}
}
case 2:
{
lean_object* v_a_299_; lean_object* v_balances_300_; lean_object* v_applied_301_; lean_object* v_custody_302_; lean_object* v_headers_303_; lean_object* v_tip_304_; lean_object* v___x_306_; uint8_t v_isShared_307_; uint8_t v_isSharedCheck_315_; 
v_a_299_ = lean_ctor_get(v_x_248_, 1);
lean_inc(v_a_299_);
lean_dec_ref_known(v_x_248_, 2);
v_balances_300_ = lean_ctor_get(v_x_247_, 0);
v_applied_301_ = lean_ctor_get(v_x_247_, 1);
v_custody_302_ = lean_ctor_get(v_x_247_, 2);
v_headers_303_ = lean_ctor_get(v_x_247_, 4);
v_tip_304_ = lean_ctor_get(v_x_247_, 5);
v_isSharedCheck_315_ = !lean_is_exclusive(v_x_247_);
if (v_isSharedCheck_315_ == 0)
{
lean_object* v_unused_316_; 
v_unused_316_ = lean_ctor_get(v_x_247_, 3);
lean_dec(v_unused_316_);
v___x_306_ = v_x_247_;
v_isShared_307_ = v_isSharedCheck_315_;
goto v_resetjp_305_;
}
else
{
lean_inc(v_tip_304_);
lean_inc(v_headers_303_);
lean_inc(v_custody_302_);
lean_inc(v_applied_301_);
lean_inc(v_balances_300_);
lean_dec(v_x_247_);
v___x_306_ = lean_box(0);
v_isShared_307_ = v_isSharedCheck_315_;
goto v_resetjp_305_;
}
v_resetjp_305_:
{
lean_object* v___x_308_; uint8_t v___x_309_; 
lean_inc_ref(v_balances_300_);
lean_inc(v_custody_302_);
v___x_308_ = lean_apply_1(v_balances_300_, v_custody_302_);
v___x_309_ = lean_nat_dec_lt(v___x_308_, v_a_299_);
lean_dec(v___x_308_);
if (v___x_309_ == 0)
{
lean_object* v___x_311_; 
if (v_isShared_307_ == 0)
{
lean_ctor_set(v___x_306_, 3, v_a_299_);
v___x_311_ = v___x_306_;
goto v_reusejp_310_;
}
else
{
lean_object* v_reuseFailAlloc_313_; 
v_reuseFailAlloc_313_ = lean_alloc_ctor(0, 6, 0);
lean_ctor_set(v_reuseFailAlloc_313_, 0, v_balances_300_);
lean_ctor_set(v_reuseFailAlloc_313_, 1, v_applied_301_);
lean_ctor_set(v_reuseFailAlloc_313_, 2, v_custody_302_);
lean_ctor_set(v_reuseFailAlloc_313_, 3, v_a_299_);
lean_ctor_set(v_reuseFailAlloc_313_, 4, v_headers_303_);
lean_ctor_set(v_reuseFailAlloc_313_, 5, v_tip_304_);
v___x_311_ = v_reuseFailAlloc_313_;
goto v_reusejp_310_;
}
v_reusejp_310_:
{
lean_object* v___x_312_; 
v___x_312_ = lean_alloc_ctor(1, 1, 0);
lean_ctor_set(v___x_312_, 0, v___x_311_);
return v___x_312_;
}
}
else
{
lean_object* v___x_314_; 
lean_del_object(v___x_306_);
lean_dec(v_tip_304_);
lean_dec_ref(v_headers_303_);
lean_dec(v_custody_302_);
lean_dec(v_applied_301_);
lean_dec_ref(v_balances_300_);
lean_dec(v_a_299_);
v___x_314_ = lean_box(0);
return v___x_314_;
}
}
}
case 3:
{
lean_object* v_a_317_; lean_object* v_a_318_; lean_object* v___x_319_; uint8_t v___x_320_; 
v_a_317_ = lean_ctor_get(v_x_248_, 1);
lean_inc(v_a_317_);
v_a_318_ = lean_ctor_get(v_x_248_, 2);
lean_inc(v_a_318_);
lean_dec_ref_known(v_x_248_, 3);
v___x_319_ = lean_unsigned_to_nat(0u);
v___x_320_ = lean_nat_dec_eq(v_a_318_, v___x_319_);
if (v___x_320_ == 0)
{
lean_object* v_balances_321_; lean_object* v_applied_322_; lean_object* v_custody_323_; lean_object* v_supply_324_; lean_object* v_headers_325_; lean_object* v_tip_326_; lean_object* v___x_328_; uint8_t v_isShared_329_; uint8_t v_isSharedCheck_347_; 
v_balances_321_ = lean_ctor_get(v_x_247_, 0);
v_applied_322_ = lean_ctor_get(v_x_247_, 1);
v_custody_323_ = lean_ctor_get(v_x_247_, 2);
v_supply_324_ = lean_ctor_get(v_x_247_, 3);
v_headers_325_ = lean_ctor_get(v_x_247_, 4);
v_tip_326_ = lean_ctor_get(v_x_247_, 5);
v_isSharedCheck_347_ = !lean_is_exclusive(v_x_247_);
if (v_isSharedCheck_347_ == 0)
{
v___x_328_ = v_x_247_;
v_isShared_329_ = v_isSharedCheck_347_;
goto v_resetjp_327_;
}
else
{
lean_inc(v_tip_326_);
lean_inc(v_headers_325_);
lean_inc(v_supply_324_);
lean_inc(v_custody_323_);
lean_inc(v_applied_322_);
lean_inc(v_balances_321_);
lean_dec(v_x_247_);
v___x_328_ = lean_box(0);
v_isShared_329_ = v_isSharedCheck_347_;
goto v_resetjp_327_;
}
v_resetjp_327_:
{
uint8_t v___x_330_; 
v___x_330_ = lean_nat_dec_eq(v_a_317_, v_custody_323_);
if (v___x_330_ == 0)
{
lean_object* v___x_331_; lean_object* v___x_332_; lean_object* v___x_333_; uint8_t v___x_334_; 
lean_inc_ref(v_balances_321_);
lean_inc(v_custody_323_);
v___x_331_ = lean_apply_1(v_balances_321_, v_custody_323_);
v___x_332_ = lean_unsigned_to_nat(500u);
v___x_333_ = lean_nat_add(v_a_318_, v___x_332_);
v___x_334_ = lean_nat_dec_lt(v___x_331_, v___x_333_);
if (v___x_334_ == 0)
{
lean_object* v___x_335_; lean_object* v___x_336_; lean_object* v___x_337_; lean_object* v___x_338_; lean_object* v___x_339_; lean_object* v___x_340_; lean_object* v___x_342_; 
v___x_335_ = lean_nat_sub(v___x_331_, v___x_333_);
lean_dec(v___x_333_);
lean_dec(v___x_331_);
lean_inc(v_custody_323_);
lean_inc_ref(v_balances_321_);
v___x_336_ = lean_alloc_closure((void*)(lp_ecyc_Ecyc_updBal___boxed), 4, 3);
lean_closure_set(v___x_336_, 0, v_balances_321_);
lean_closure_set(v___x_336_, 1, v_custody_323_);
lean_closure_set(v___x_336_, 2, v___x_335_);
lean_inc(v_a_317_);
v___x_337_ = lean_apply_1(v_balances_321_, v_a_317_);
v___x_338_ = lean_nat_add(v___x_337_, v_a_318_);
lean_dec(v___x_337_);
v___x_339_ = lean_alloc_closure((void*)(lp_ecyc_Ecyc_updBal___boxed), 4, 3);
lean_closure_set(v___x_339_, 0, v___x_336_);
lean_closure_set(v___x_339_, 1, v_a_317_);
lean_closure_set(v___x_339_, 2, v___x_338_);
v___x_340_ = lean_nat_sub(v_supply_324_, v_a_318_);
lean_dec(v_a_318_);
lean_dec(v_supply_324_);
if (v_isShared_329_ == 0)
{
lean_ctor_set(v___x_328_, 3, v___x_340_);
lean_ctor_set(v___x_328_, 0, v___x_339_);
v___x_342_ = v___x_328_;
goto v_reusejp_341_;
}
else
{
lean_object* v_reuseFailAlloc_344_; 
v_reuseFailAlloc_344_ = lean_alloc_ctor(0, 6, 0);
lean_ctor_set(v_reuseFailAlloc_344_, 0, v___x_339_);
lean_ctor_set(v_reuseFailAlloc_344_, 1, v_applied_322_);
lean_ctor_set(v_reuseFailAlloc_344_, 2, v_custody_323_);
lean_ctor_set(v_reuseFailAlloc_344_, 3, v___x_340_);
lean_ctor_set(v_reuseFailAlloc_344_, 4, v_headers_325_);
lean_ctor_set(v_reuseFailAlloc_344_, 5, v_tip_326_);
v___x_342_ = v_reuseFailAlloc_344_;
goto v_reusejp_341_;
}
v_reusejp_341_:
{
lean_object* v___x_343_; 
v___x_343_ = lean_alloc_ctor(1, 1, 0);
lean_ctor_set(v___x_343_, 0, v___x_342_);
return v___x_343_;
}
}
else
{
lean_object* v___x_345_; 
lean_dec(v___x_333_);
lean_dec(v___x_331_);
lean_del_object(v___x_328_);
lean_dec(v_tip_326_);
lean_dec_ref(v_headers_325_);
lean_dec(v_supply_324_);
lean_dec(v_custody_323_);
lean_dec(v_applied_322_);
lean_dec_ref(v_balances_321_);
lean_dec(v_a_318_);
lean_dec(v_a_317_);
v___x_345_ = lean_box(0);
return v___x_345_;
}
}
else
{
lean_object* v___x_346_; 
lean_del_object(v___x_328_);
lean_dec(v_tip_326_);
lean_dec_ref(v_headers_325_);
lean_dec(v_supply_324_);
lean_dec(v_custody_323_);
lean_dec(v_applied_322_);
lean_dec_ref(v_balances_321_);
lean_dec(v_a_318_);
lean_dec(v_a_317_);
v___x_346_ = lean_box(0);
return v___x_346_;
}
}
}
else
{
lean_object* v___x_348_; 
lean_dec(v_a_318_);
lean_dec(v_a_317_);
lean_dec_ref(v_x_247_);
v___x_348_ = lean_box(0);
return v___x_348_;
}
}
case 4:
{
lean_object* v_a_349_; lean_object* v_a_350_; lean_object* v_balances_351_; lean_object* v_applied_352_; lean_object* v_custody_353_; lean_object* v_supply_354_; lean_object* v_headers_355_; lean_object* v_tip_356_; lean_object* v___x_358_; uint8_t v_isShared_359_; uint8_t v_isSharedCheck_376_; 
v_a_349_ = lean_ctor_get(v_x_248_, 1);
lean_inc(v_a_349_);
v_a_350_ = lean_ctor_get(v_x_248_, 2);
lean_inc(v_a_350_);
lean_dec_ref_known(v_x_248_, 3);
v_balances_351_ = lean_ctor_get(v_x_247_, 0);
v_applied_352_ = lean_ctor_get(v_x_247_, 1);
v_custody_353_ = lean_ctor_get(v_x_247_, 2);
v_supply_354_ = lean_ctor_get(v_x_247_, 3);
v_headers_355_ = lean_ctor_get(v_x_247_, 4);
v_tip_356_ = lean_ctor_get(v_x_247_, 5);
v_isSharedCheck_376_ = !lean_is_exclusive(v_x_247_);
if (v_isSharedCheck_376_ == 0)
{
v___x_358_ = v_x_247_;
v_isShared_359_ = v_isSharedCheck_376_;
goto v_resetjp_357_;
}
else
{
lean_inc(v_tip_356_);
lean_inc(v_headers_355_);
lean_inc(v_supply_354_);
lean_inc(v_custody_353_);
lean_inc(v_applied_352_);
lean_inc(v_balances_351_);
lean_dec(v_x_247_);
v___x_358_ = lean_box(0);
v_isShared_359_ = v_isSharedCheck_376_;
goto v_resetjp_357_;
}
v_resetjp_357_:
{
uint8_t v___x_360_; 
v___x_360_ = lean_nat_dec_eq(v_a_349_, v_custody_353_);
if (v___x_360_ == 0)
{
lean_object* v___x_361_; uint8_t v___x_362_; 
v___x_361_ = lean_unsigned_to_nat(10000u);
v___x_362_ = lean_nat_dec_lt(v_a_350_, v___x_361_);
if (v___x_362_ == 0)
{
lean_object* v___x_363_; lean_object* v___x_364_; lean_object* v___x_365_; uint8_t v___x_366_; 
lean_inc_ref(v_balances_351_);
lean_inc(v_a_349_);
v___x_363_ = lean_apply_1(v_balances_351_, v_a_349_);
v___x_364_ = lean_unsigned_to_nat(500u);
v___x_365_ = lean_nat_add(v_a_350_, v___x_364_);
lean_dec(v_a_350_);
v___x_366_ = lean_nat_dec_lt(v___x_363_, v___x_365_);
if (v___x_366_ == 0)
{
lean_object* v___x_367_; lean_object* v___x_368_; lean_object* v___x_370_; 
v___x_367_ = lean_nat_sub(v___x_363_, v___x_365_);
lean_dec(v___x_365_);
lean_dec(v___x_363_);
v___x_368_ = lean_alloc_closure((void*)(lp_ecyc_Ecyc_updBal___boxed), 4, 3);
lean_closure_set(v___x_368_, 0, v_balances_351_);
lean_closure_set(v___x_368_, 1, v_a_349_);
lean_closure_set(v___x_368_, 2, v___x_367_);
if (v_isShared_359_ == 0)
{
lean_ctor_set(v___x_358_, 0, v___x_368_);
v___x_370_ = v___x_358_;
goto v_reusejp_369_;
}
else
{
lean_object* v_reuseFailAlloc_372_; 
v_reuseFailAlloc_372_ = lean_alloc_ctor(0, 6, 0);
lean_ctor_set(v_reuseFailAlloc_372_, 0, v___x_368_);
lean_ctor_set(v_reuseFailAlloc_372_, 1, v_applied_352_);
lean_ctor_set(v_reuseFailAlloc_372_, 2, v_custody_353_);
lean_ctor_set(v_reuseFailAlloc_372_, 3, v_supply_354_);
lean_ctor_set(v_reuseFailAlloc_372_, 4, v_headers_355_);
lean_ctor_set(v_reuseFailAlloc_372_, 5, v_tip_356_);
v___x_370_ = v_reuseFailAlloc_372_;
goto v_reusejp_369_;
}
v_reusejp_369_:
{
lean_object* v___x_371_; 
v___x_371_ = lean_alloc_ctor(1, 1, 0);
lean_ctor_set(v___x_371_, 0, v___x_370_);
return v___x_371_;
}
}
else
{
lean_object* v___x_373_; 
lean_dec(v___x_365_);
lean_dec(v___x_363_);
lean_del_object(v___x_358_);
lean_dec(v_tip_356_);
lean_dec_ref(v_headers_355_);
lean_dec(v_supply_354_);
lean_dec(v_custody_353_);
lean_dec(v_applied_352_);
lean_dec_ref(v_balances_351_);
lean_dec(v_a_349_);
v___x_373_ = lean_box(0);
return v___x_373_;
}
}
else
{
lean_object* v___x_374_; 
lean_del_object(v___x_358_);
lean_dec(v_tip_356_);
lean_dec_ref(v_headers_355_);
lean_dec(v_supply_354_);
lean_dec(v_custody_353_);
lean_dec(v_applied_352_);
lean_dec_ref(v_balances_351_);
lean_dec(v_a_350_);
lean_dec(v_a_349_);
v___x_374_ = lean_box(0);
return v___x_374_;
}
}
else
{
lean_object* v___x_375_; 
lean_del_object(v___x_358_);
lean_dec(v_tip_356_);
lean_dec_ref(v_headers_355_);
lean_dec(v_supply_354_);
lean_dec(v_custody_353_);
lean_dec(v_applied_352_);
lean_dec_ref(v_balances_351_);
lean_dec(v_a_350_);
lean_dec(v_a_349_);
v___x_375_ = lean_box(0);
return v___x_375_;
}
}
}
default: 
{
lean_object* v_a_377_; lean_object* v_a_378_; lean_object* v_tip_379_; lean_object* v___x_380_; lean_object* v___x_381_; uint8_t v___x_382_; 
v_a_377_ = lean_ctor_get(v_x_248_, 1);
lean_inc(v_a_377_);
v_a_378_ = lean_ctor_get(v_x_248_, 2);
lean_inc_ref(v_a_378_);
lean_dec_ref_known(v_x_248_, 3);
v_tip_379_ = lean_ctor_get(v_x_247_, 5);
v___x_380_ = lean_unsigned_to_nat(1u);
v___x_381_ = lean_nat_add(v_tip_379_, v___x_380_);
v___x_382_ = lean_nat_dec_eq(v_a_377_, v___x_381_);
lean_dec(v___x_381_);
if (v___x_382_ == 0)
{
lean_object* v___x_383_; 
lean_dec_ref(v_a_378_);
lean_dec(v_a_377_);
lean_dec_ref(v_x_247_);
v___x_383_ = lean_box(0);
return v___x_383_;
}
else
{
lean_object* v___x_384_; 
v___x_384_ = lp_ecyc_Ecyc_checkAnchor(v_x_247_, v_a_377_, v_a_378_);
return v___x_384_;
}
}
}
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_apply(lean_object* v_s_385_, lean_object* v_tx_386_){
_start:
{
lean_object* v___y_388_; lean_object* v_a_417_; 
v_a_417_ = lean_ctor_get(v_tx_386_, 0);
lean_inc(v_a_417_);
v___y_388_ = v_a_417_;
goto v___jp_387_;
v___jp_387_:
{
lean_object* v_applied_389_; uint8_t v___x_390_; 
v_applied_389_ = lean_ctor_get(v_s_385_, 1);
lean_inc(v_applied_389_);
v___x_390_ = l_List_elem___at___00Lean_Meta_Occurrences_contains_spec__0(v___y_388_, v_applied_389_);
if (v___x_390_ == 0)
{
lean_object* v___x_391_; 
v___x_391_ = lp_ecyc_Ecyc_applyCore(v_s_385_, v_tx_386_);
if (lean_obj_tag(v___x_391_) == 0)
{
lean_dec(v_applied_389_);
lean_dec(v___y_388_);
return v___x_391_;
}
else
{
lean_object* v_val_392_; lean_object* v___x_394_; uint8_t v_isShared_395_; uint8_t v_isSharedCheck_415_; 
v_val_392_ = lean_ctor_get(v___x_391_, 0);
v_isSharedCheck_415_ = !lean_is_exclusive(v___x_391_);
if (v_isSharedCheck_415_ == 0)
{
v___x_394_ = v___x_391_;
v_isShared_395_ = v_isSharedCheck_415_;
goto v_resetjp_393_;
}
else
{
lean_inc(v_val_392_);
lean_dec(v___x_391_);
v___x_394_ = lean_box(0);
v_isShared_395_ = v_isSharedCheck_415_;
goto v_resetjp_393_;
}
v_resetjp_393_:
{
lean_object* v_balances_396_; lean_object* v_custody_397_; lean_object* v_supply_398_; lean_object* v_headers_399_; lean_object* v_tip_400_; lean_object* v___x_402_; uint8_t v_isShared_403_; uint8_t v_isSharedCheck_413_; 
v_balances_396_ = lean_ctor_get(v_val_392_, 0);
v_custody_397_ = lean_ctor_get(v_val_392_, 2);
v_supply_398_ = lean_ctor_get(v_val_392_, 3);
v_headers_399_ = lean_ctor_get(v_val_392_, 4);
v_tip_400_ = lean_ctor_get(v_val_392_, 5);
v_isSharedCheck_413_ = !lean_is_exclusive(v_val_392_);
if (v_isSharedCheck_413_ == 0)
{
lean_object* v_unused_414_; 
v_unused_414_ = lean_ctor_get(v_val_392_, 1);
lean_dec(v_unused_414_);
v___x_402_ = v_val_392_;
v_isShared_403_ = v_isSharedCheck_413_;
goto v_resetjp_401_;
}
else
{
lean_inc(v_tip_400_);
lean_inc(v_headers_399_);
lean_inc(v_supply_398_);
lean_inc(v_custody_397_);
lean_inc(v_balances_396_);
lean_dec(v_val_392_);
v___x_402_ = lean_box(0);
v_isShared_403_ = v_isSharedCheck_413_;
goto v_resetjp_401_;
}
v_resetjp_401_:
{
lean_object* v___x_404_; lean_object* v___x_405_; lean_object* v___x_406_; lean_object* v___x_408_; 
v___x_404_ = lean_box(0);
v___x_405_ = lean_alloc_ctor(1, 2, 0);
lean_ctor_set(v___x_405_, 0, v___y_388_);
lean_ctor_set(v___x_405_, 1, v___x_404_);
v___x_406_ = l_List_appendTR___redArg(v_applied_389_, v___x_405_);
if (v_isShared_403_ == 0)
{
lean_ctor_set(v___x_402_, 1, v___x_406_);
v___x_408_ = v___x_402_;
goto v_reusejp_407_;
}
else
{
lean_object* v_reuseFailAlloc_412_; 
v_reuseFailAlloc_412_ = lean_alloc_ctor(0, 6, 0);
lean_ctor_set(v_reuseFailAlloc_412_, 0, v_balances_396_);
lean_ctor_set(v_reuseFailAlloc_412_, 1, v___x_406_);
lean_ctor_set(v_reuseFailAlloc_412_, 2, v_custody_397_);
lean_ctor_set(v_reuseFailAlloc_412_, 3, v_supply_398_);
lean_ctor_set(v_reuseFailAlloc_412_, 4, v_headers_399_);
lean_ctor_set(v_reuseFailAlloc_412_, 5, v_tip_400_);
v___x_408_ = v_reuseFailAlloc_412_;
goto v_reusejp_407_;
}
v_reusejp_407_:
{
lean_object* v___x_410_; 
if (v_isShared_395_ == 0)
{
lean_ctor_set(v___x_394_, 0, v___x_408_);
v___x_410_ = v___x_394_;
goto v_reusejp_409_;
}
else
{
lean_object* v_reuseFailAlloc_411_; 
v_reuseFailAlloc_411_ = lean_alloc_ctor(1, 1, 0);
lean_ctor_set(v_reuseFailAlloc_411_, 0, v___x_408_);
v___x_410_ = v_reuseFailAlloc_411_;
goto v_reusejp_409_;
}
v_reusejp_409_:
{
return v___x_410_;
}
}
}
}
}
}
else
{
lean_object* v___x_416_; 
lean_dec(v_applied_389_);
lean_dec(v___y_388_);
lean_dec_ref(v_tx_386_);
lean_dec_ref(v_s_385_);
v___x_416_ = lean_box(0);
return v___x_416_;
}
}
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_genesisState___lam__0(lean_object* v_x_418_){
_start:
{
lean_object* v___x_419_; 
v___x_419_ = lean_unsigned_to_nat(0u);
return v___x_419_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_genesisState___lam__0___boxed(lean_object* v_x_420_){
_start:
{
lean_object* v_res_421_; 
v_res_421_ = lp_ecyc_Ecyc_genesisState___lam__0(v_x_420_);
lean_dec(v_x_420_);
return v_res_421_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_genesisState___lam__1(lean_object* v___x_422_, lean_object* v_g_423_, lean_object* v_k_424_){
_start:
{
uint8_t v___x_425_; 
v___x_425_ = lean_nat_dec_eq(v_k_424_, v___x_422_);
if (v___x_425_ == 0)
{
lean_object* v___x_426_; 
lean_dec_ref(v_g_423_);
v___x_426_ = lean_box(0);
return v___x_426_;
}
else
{
lean_object* v___x_427_; 
v___x_427_ = lean_alloc_ctor(1, 1, 0);
lean_ctor_set(v___x_427_, 0, v_g_423_);
return v___x_427_;
}
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_genesisState___lam__1___boxed(lean_object* v___x_428_, lean_object* v_g_429_, lean_object* v_k_430_){
_start:
{
lean_object* v_res_431_; 
v_res_431_ = lp_ecyc_Ecyc_genesisState___lam__1(v___x_428_, v_g_429_, v_k_430_);
lean_dec(v_k_430_);
lean_dec(v___x_428_);
return v_res_431_;
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_genesisState(lean_object* v_g_433_){
_start:
{
lean_object* v___f_434_; lean_object* v___x_435_; lean_object* v___x_436_; lean_object* v___f_437_; lean_object* v___x_438_; 
v___f_434_ = ((lean_object*)(lp_ecyc_Ecyc_genesisState___closed__0));
v___x_435_ = lean_box(0);
v___x_436_ = lean_unsigned_to_nat(0u);
v___f_437_ = lean_alloc_closure((void*)(lp_ecyc_Ecyc_genesisState___lam__1___boxed), 3, 2);
lean_closure_set(v___f_437_, 0, v___x_436_);
lean_closure_set(v___f_437_, 1, v_g_433_);
v___x_438_ = lean_alloc_ctor(0, 6, 0);
lean_ctor_set(v___x_438_, 0, v___f_434_);
lean_ctor_set(v___x_438_, 1, v___x_435_);
lean_ctor_set(v___x_438_, 2, v___x_436_);
lean_ctor_set(v___x_438_, 3, v___x_436_);
lean_ctor_set(v___x_438_, 4, v___f_437_);
lean_ctor_set(v___x_438_, 5, v___x_436_);
return v___x_438_;
}
}
lean_object* initialize_Init(uint8_t builtin);
lean_object* initialize_Init(uint8_t builtin);
void lean_initialize_runtime_module();
static bool _G_initialized = false;
LEAN_EXPORT lean_object* initialize_ecyc_Ecyc_Model(uint8_t builtin) {
lean_object * res;
if (_G_initialized) return lean_io_result_mk_ok(lean_box(0));
_G_initialized = true;
lean_initialize_runtime_module();
res = initialize_Init(builtin);
if (lean_io_result_is_error(res)) return res;
lean_dec_ref(res);
res = initialize_Init(builtin);
if (lean_io_result_is_error(res)) return res;
lean_dec_ref(res);
lp_ecyc_Ecyc_TxFee = _init_lp_ecyc_Ecyc_TxFee();
lean_mark_persistent(lp_ecyc_Ecyc_TxFee);
lp_ecyc_Ecyc_DustSats = _init_lp_ecyc_Ecyc_DustSats();
lean_mark_persistent(lp_ecyc_Ecyc_DustSats);
return lean_io_result_mk_ok(lean_box(0));
}
#ifdef __cplusplus
}
#endif
