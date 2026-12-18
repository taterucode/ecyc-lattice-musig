// Lean compiler output
// Module: Ecyc.Tests
// Imports: public import Init public meta import Init public import Ecyc.Model public import Ecyc.Replay public import Ecyc.Reserve public import Ecyc.Anchor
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
lean_object* lp_ecyc_Ecyc_genesisState(lean_object*);
uint8_t lean_nat_dec_eq(lean_object*, lean_object*);
lean_object* lp_ecyc_Ecyc_apply(lean_object*, lean_object*);
static const lean_ctor_object lp_ecyc_Ecyc_gh___closed__0_value = {.m_header = {.m_rc = 0, .m_cs_sz = sizeof(lean_ctor_object) + sizeof(void*)*2 + 8, .m_other = 2, .m_tag = 0}, .m_objs = {((lean_object*)(((size_t)(0) << 1) | 1)),((lean_object*)(((size_t)(7) << 1) | 1)),LEAN_SCALAR_PTR_LITERAL(1, 0, 0, 0, 0, 0, 0, 0)}};
static const lean_object* lp_ecyc_Ecyc_gh___closed__0 = (const lean_object*)&lp_ecyc_Ecyc_gh___closed__0_value;
LEAN_EXPORT const lean_object* lp_ecyc_Ecyc_gh = (const lean_object*)&lp_ecyc_Ecyc_gh___closed__0_value;
static const lean_ctor_object lp_ecyc_Ecyc_h1___closed__0_value = {.m_header = {.m_rc = 0, .m_cs_sz = sizeof(lean_ctor_object) + sizeof(void*)*2 + 8, .m_other = 2, .m_tag = 0}, .m_objs = {((lean_object*)(((size_t)(7) << 1) | 1)),((lean_object*)(((size_t)(8) << 1) | 1)),LEAN_SCALAR_PTR_LITERAL(1, 0, 0, 0, 0, 0, 0, 0)}};
static const lean_object* lp_ecyc_Ecyc_h1___closed__0 = (const lean_object*)&lp_ecyc_Ecyc_h1___closed__0_value;
LEAN_EXPORT const lean_object* lp_ecyc_Ecyc_h1 = (const lean_object*)&lp_ecyc_Ecyc_h1___closed__0_value;
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_s0___lam__0(lean_object*);
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_s0___lam__0___boxed(lean_object*);
static lean_once_cell_t lp_ecyc_Ecyc_s0___closed__0_once = LEAN_ONCE_CELL_INITIALIZER;
static lean_object* lp_ecyc_Ecyc_s0___closed__0;
static const lean_closure_object lp_ecyc_Ecyc_s0___closed__1_value = {.m_header = {.m_rc = 0, .m_cs_sz = sizeof(lean_closure_object) + sizeof(void*)*0, .m_other = 0, .m_tag = 245}, .m_fun = (void*)lp_ecyc_Ecyc_s0___lam__0___boxed, .m_arity = 1, .m_num_fixed = 0, .m_objs = {} };
static const lean_object* lp_ecyc_Ecyc_s0___closed__1 = (const lean_object*)&lp_ecyc_Ecyc_s0___closed__1_value;
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_s0;
static const lean_ctor_object lp_ecyc_Ecyc_s1___closed__0_value = {.m_header = {.m_rc = 0, .m_cs_sz = sizeof(lean_ctor_object) + sizeof(void*)*2 + 0, .m_other = 2, .m_tag = 1}, .m_objs = {((lean_object*)(((size_t)(10) << 1) | 1)),((lean_object*)(((size_t)(5000000) << 1) | 1))}};
static const lean_object* lp_ecyc_Ecyc_s1___closed__0 = (const lean_object*)&lp_ecyc_Ecyc_s1___closed__0_value;
static lean_once_cell_t lp_ecyc_Ecyc_s1___closed__1_once = LEAN_ONCE_CELL_INITIALIZER;
static lean_object* lp_ecyc_Ecyc_s1___closed__1;
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_s1;
static const lean_ctor_object lp_ecyc_Ecyc_s2___closed__0_value = {.m_header = {.m_rc = 0, .m_cs_sz = sizeof(lean_ctor_object) + sizeof(void*)*2 + 0, .m_other = 2, .m_tag = 2}, .m_objs = {((lean_object*)(((size_t)(11) << 1) | 1)),((lean_object*)(((size_t)(4000000) << 1) | 1))}};
static const lean_object* lp_ecyc_Ecyc_s2___closed__0 = (const lean_object*)&lp_ecyc_Ecyc_s2___closed__0_value;
static lean_once_cell_t lp_ecyc_Ecyc_s2___closed__1_once = LEAN_ONCE_CELL_INITIALIZER;
static lean_object* lp_ecyc_Ecyc_s2___closed__1;
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_s2;
static const lean_ctor_object lp_ecyc_Ecyc_s3___closed__0_value = {.m_header = {.m_rc = 0, .m_cs_sz = sizeof(lean_ctor_object) + sizeof(void*)*4 + 0, .m_other = 4, .m_tag = 0}, .m_objs = {((lean_object*)(((size_t)(12) << 1) | 1)),((lean_object*)(((size_t)(1) << 1) | 1)),((lean_object*)(((size_t)(2) << 1) | 1)),((lean_object*)(((size_t)(1000000) << 1) | 1))}};
static const lean_object* lp_ecyc_Ecyc_s3___closed__0 = (const lean_object*)&lp_ecyc_Ecyc_s3___closed__0_value;
static lean_once_cell_t lp_ecyc_Ecyc_s3___closed__1_once = LEAN_ONCE_CELL_INITIALIZER;
static lean_object* lp_ecyc_Ecyc_s3___closed__1;
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_s3;
static const lean_ctor_object lp_ecyc_Ecyc_s4___closed__0_value = {.m_header = {.m_rc = 0, .m_cs_sz = sizeof(lean_ctor_object) + sizeof(void*)*3 + 0, .m_other = 3, .m_tag = 3}, .m_objs = {((lean_object*)(((size_t)(13) << 1) | 1)),((lean_object*)(((size_t)(1) << 1) | 1)),((lean_object*)(((size_t)(500000) << 1) | 1))}};
static const lean_object* lp_ecyc_Ecyc_s4___closed__0 = (const lean_object*)&lp_ecyc_Ecyc_s4___closed__0_value;
static lean_once_cell_t lp_ecyc_Ecyc_s4___closed__1_once = LEAN_ONCE_CELL_INITIALIZER;
static lean_object* lp_ecyc_Ecyc_s4___closed__1;
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_s4;
static const lean_ctor_object lp_ecyc_Ecyc_s5___closed__0_value = {.m_header = {.m_rc = 0, .m_cs_sz = sizeof(lean_ctor_object) + sizeof(void*)*3 + 0, .m_other = 3, .m_tag = 5}, .m_objs = {((lean_object*)(((size_t)(14) << 1) | 1)),((lean_object*)(((size_t)(1) << 1) | 1)),((lean_object*)&lp_ecyc_Ecyc_h1___closed__0_value)}};
static const lean_object* lp_ecyc_Ecyc_s5___closed__0 = (const lean_object*)&lp_ecyc_Ecyc_s5___closed__0_value;
static lean_once_cell_t lp_ecyc_Ecyc_s5___closed__1_once = LEAN_ONCE_CELL_INITIALIZER;
static lean_object* lp_ecyc_Ecyc_s5___closed__1;
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_s5;
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_s0___lam__0(lean_object* v_a_11_){
_start:
{
lean_object* v___x_12_; uint8_t v___x_13_; 
v___x_12_ = lean_unsigned_to_nat(1u);
v___x_13_ = lean_nat_dec_eq(v_a_11_, v___x_12_);
if (v___x_13_ == 0)
{
lean_object* v___x_14_; 
v___x_14_ = lean_unsigned_to_nat(0u);
return v___x_14_;
}
else
{
lean_object* v___x_15_; 
v___x_15_ = lean_unsigned_to_nat(10000000u);
return v___x_15_;
}
}
}
LEAN_EXPORT lean_object* lp_ecyc_Ecyc_s0___lam__0___boxed(lean_object* v_a_16_){
_start:
{
lean_object* v_res_17_; 
v_res_17_ = lp_ecyc_Ecyc_s0___lam__0(v_a_16_);
lean_dec(v_a_16_);
return v_res_17_;
}
}
static lean_object* _init_lp_ecyc_Ecyc_s0___closed__0(void){
_start:
{
lean_object* v___x_18_; lean_object* v___x_19_; 
v___x_18_ = ((lean_object*)(lp_ecyc_Ecyc_gh));
v___x_19_ = lp_ecyc_Ecyc_genesisState(v___x_18_);
return v___x_19_;
}
}
static lean_object* _init_lp_ecyc_Ecyc_s0(void){
_start:
{
lean_object* v___x_21_; lean_object* v_headers_22_; lean_object* v___x_23_; lean_object* v___x_24_; lean_object* v___f_25_; lean_object* v___x_26_; 
v___x_21_ = lean_obj_once(&lp_ecyc_Ecyc_s0___closed__0, &lp_ecyc_Ecyc_s0___closed__0_once, _init_lp_ecyc_Ecyc_s0___closed__0);
v_headers_22_ = lean_ctor_get(v___x_21_, 4);
v___x_23_ = lean_unsigned_to_nat(0u);
v___x_24_ = lean_box(0);
v___f_25_ = ((lean_object*)(lp_ecyc_Ecyc_s0___closed__1));
lean_inc_ref(v_headers_22_);
v___x_26_ = lean_alloc_ctor(0, 6, 0);
lean_ctor_set(v___x_26_, 0, v___f_25_);
lean_ctor_set(v___x_26_, 1, v___x_24_);
lean_ctor_set(v___x_26_, 2, v___x_23_);
lean_ctor_set(v___x_26_, 3, v___x_23_);
lean_ctor_set(v___x_26_, 4, v_headers_22_);
lean_ctor_set(v___x_26_, 5, v___x_23_);
return v___x_26_;
}
}
static lean_object* _init_lp_ecyc_Ecyc_s1___closed__1(void){
_start:
{
lean_object* v___x_30_; lean_object* v___x_31_; lean_object* v___x_32_; 
v___x_30_ = ((lean_object*)(lp_ecyc_Ecyc_s1___closed__0));
v___x_31_ = lp_ecyc_Ecyc_s0;
v___x_32_ = lp_ecyc_Ecyc_apply(v___x_31_, v___x_30_);
return v___x_32_;
}
}
static lean_object* _init_lp_ecyc_Ecyc_s1(void){
_start:
{
lean_object* v___x_33_; lean_object* v___x_34_; 
v___x_33_ = lp_ecyc_Ecyc_s0;
v___x_34_ = lean_obj_once(&lp_ecyc_Ecyc_s1___closed__1, &lp_ecyc_Ecyc_s1___closed__1_once, _init_lp_ecyc_Ecyc_s1___closed__1);
if (lean_obj_tag(v___x_34_) == 0)
{
return v___x_33_;
}
else
{
lean_object* v_val_35_; 
v_val_35_ = lean_ctor_get(v___x_34_, 0);
lean_inc(v_val_35_);
return v_val_35_;
}
}
}
static lean_object* _init_lp_ecyc_Ecyc_s2___closed__1(void){
_start:
{
lean_object* v___x_39_; lean_object* v___x_40_; lean_object* v___x_41_; 
v___x_39_ = ((lean_object*)(lp_ecyc_Ecyc_s2___closed__0));
v___x_40_ = lp_ecyc_Ecyc_s1;
v___x_41_ = lp_ecyc_Ecyc_apply(v___x_40_, v___x_39_);
return v___x_41_;
}
}
static lean_object* _init_lp_ecyc_Ecyc_s2(void){
_start:
{
lean_object* v___x_42_; lean_object* v___x_43_; 
v___x_42_ = lp_ecyc_Ecyc_s1;
v___x_43_ = lean_obj_once(&lp_ecyc_Ecyc_s2___closed__1, &lp_ecyc_Ecyc_s2___closed__1_once, _init_lp_ecyc_Ecyc_s2___closed__1);
if (lean_obj_tag(v___x_43_) == 0)
{
return v___x_42_;
}
else
{
lean_object* v_val_44_; 
v_val_44_ = lean_ctor_get(v___x_43_, 0);
lean_inc(v_val_44_);
return v_val_44_;
}
}
}
static lean_object* _init_lp_ecyc_Ecyc_s3___closed__1(void){
_start:
{
lean_object* v___x_50_; lean_object* v___x_51_; lean_object* v___x_52_; 
v___x_50_ = ((lean_object*)(lp_ecyc_Ecyc_s3___closed__0));
v___x_51_ = lp_ecyc_Ecyc_s2;
v___x_52_ = lp_ecyc_Ecyc_apply(v___x_51_, v___x_50_);
return v___x_52_;
}
}
static lean_object* _init_lp_ecyc_Ecyc_s3(void){
_start:
{
lean_object* v___x_53_; lean_object* v___x_54_; 
v___x_53_ = lp_ecyc_Ecyc_s2;
v___x_54_ = lean_obj_once(&lp_ecyc_Ecyc_s3___closed__1, &lp_ecyc_Ecyc_s3___closed__1_once, _init_lp_ecyc_Ecyc_s3___closed__1);
if (lean_obj_tag(v___x_54_) == 0)
{
return v___x_53_;
}
else
{
lean_object* v_val_55_; 
v_val_55_ = lean_ctor_get(v___x_54_, 0);
lean_inc(v_val_55_);
return v_val_55_;
}
}
}
static lean_object* _init_lp_ecyc_Ecyc_s4___closed__1(void){
_start:
{
lean_object* v___x_60_; lean_object* v___x_61_; lean_object* v___x_62_; 
v___x_60_ = ((lean_object*)(lp_ecyc_Ecyc_s4___closed__0));
v___x_61_ = lp_ecyc_Ecyc_s3;
v___x_62_ = lp_ecyc_Ecyc_apply(v___x_61_, v___x_60_);
return v___x_62_;
}
}
static lean_object* _init_lp_ecyc_Ecyc_s4(void){
_start:
{
lean_object* v___x_63_; lean_object* v___x_64_; 
v___x_63_ = lp_ecyc_Ecyc_s3;
v___x_64_ = lean_obj_once(&lp_ecyc_Ecyc_s4___closed__1, &lp_ecyc_Ecyc_s4___closed__1_once, _init_lp_ecyc_Ecyc_s4___closed__1);
if (lean_obj_tag(v___x_64_) == 0)
{
return v___x_63_;
}
else
{
lean_object* v_val_65_; 
v_val_65_ = lean_ctor_get(v___x_64_, 0);
lean_inc(v_val_65_);
return v_val_65_;
}
}
}
static lean_object* _init_lp_ecyc_Ecyc_s5___closed__1(void){
_start:
{
lean_object* v___x_70_; lean_object* v___x_71_; lean_object* v___x_72_; 
v___x_70_ = ((lean_object*)(lp_ecyc_Ecyc_s5___closed__0));
v___x_71_ = lp_ecyc_Ecyc_s4;
v___x_72_ = lp_ecyc_Ecyc_apply(v___x_71_, v___x_70_);
return v___x_72_;
}
}
static lean_object* _init_lp_ecyc_Ecyc_s5(void){
_start:
{
lean_object* v___x_73_; lean_object* v___x_74_; 
v___x_73_ = lp_ecyc_Ecyc_s4;
v___x_74_ = lean_obj_once(&lp_ecyc_Ecyc_s5___closed__1, &lp_ecyc_Ecyc_s5___closed__1_once, _init_lp_ecyc_Ecyc_s5___closed__1);
if (lean_obj_tag(v___x_74_) == 0)
{
return v___x_73_;
}
else
{
lean_object* v_val_75_; 
v_val_75_ = lean_ctor_get(v___x_74_, 0);
lean_inc(v_val_75_);
return v_val_75_;
}
}
}
lean_object* initialize_Init(uint8_t builtin);
lean_object* initialize_Init(uint8_t builtin);
lean_object* initialize_ecyc_Ecyc_Model(uint8_t builtin);
lean_object* initialize_ecyc_Ecyc_Replay(uint8_t builtin);
lean_object* initialize_ecyc_Ecyc_Reserve(uint8_t builtin);
lean_object* initialize_ecyc_Ecyc_Anchor(uint8_t builtin);
void lean_initialize_runtime_module();
static bool _G_initialized = false;
LEAN_EXPORT lean_object* initialize_ecyc_Ecyc_Tests(uint8_t builtin) {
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
res = initialize_ecyc_Ecyc_Model(builtin);
if (lean_io_result_is_error(res)) return res;
lean_dec_ref(res);
res = initialize_ecyc_Ecyc_Replay(builtin);
if (lean_io_result_is_error(res)) return res;
lean_dec_ref(res);
res = initialize_ecyc_Ecyc_Reserve(builtin);
if (lean_io_result_is_error(res)) return res;
lean_dec_ref(res);
res = initialize_ecyc_Ecyc_Anchor(builtin);
if (lean_io_result_is_error(res)) return res;
lean_dec_ref(res);
lp_ecyc_Ecyc_s0 = _init_lp_ecyc_Ecyc_s0();
lean_mark_persistent(lp_ecyc_Ecyc_s0);
lp_ecyc_Ecyc_s1 = _init_lp_ecyc_Ecyc_s1();
lean_mark_persistent(lp_ecyc_Ecyc_s1);
lp_ecyc_Ecyc_s2 = _init_lp_ecyc_Ecyc_s2();
lean_mark_persistent(lp_ecyc_Ecyc_s2);
lp_ecyc_Ecyc_s3 = _init_lp_ecyc_Ecyc_s3();
lean_mark_persistent(lp_ecyc_Ecyc_s3);
lp_ecyc_Ecyc_s4 = _init_lp_ecyc_Ecyc_s4();
lean_mark_persistent(lp_ecyc_Ecyc_s4);
lp_ecyc_Ecyc_s5 = _init_lp_ecyc_Ecyc_s5();
lean_mark_persistent(lp_ecyc_Ecyc_s5);
return lean_io_result_mk_ok(lean_box(0));
}
#ifdef __cplusplus
}
#endif
