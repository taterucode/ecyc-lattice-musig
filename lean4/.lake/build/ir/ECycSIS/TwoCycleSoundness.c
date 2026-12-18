// Lean compiler output
// Module: ECycSIS.TwoCycleSoundness
// Imports: Init ECycSIS.ChamberUniqueness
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
LEAN_EXPORT lean_object* l_ECycSIS_paramsQCRT;
static lean_object* l_ECycSIS_paramsQCRT___closed__3;
static lean_object* l_ECycSIS_paramsQ1___closed__1;
static lean_object* l_ECycSIS_paramsQ2___closed__1;
LEAN_EXPORT lean_object* l_ECycSIS_paramsQ1;
lean_object* lean_nat_to_int(lean_object*);
static lean_object* l_ECycSIS_paramsQ2___closed__3;
static lean_object* l_ECycSIS_paramsQCRT___closed__1;
static lean_object* l_ECycSIS_paramsQ1___closed__2;
static lean_object* l_ECycSIS_paramsQ2___closed__2;
static lean_object* l_ECycSIS_paramsQCRT___closed__2;
static lean_object* l_ECycSIS_paramsQ1___closed__3;
LEAN_EXPORT lean_object* l_ECycSIS_paramsQ2;
static lean_object* _init_l_ECycSIS_paramsQ1___closed__1() {
_start:
{
lean_object* x_1; lean_object* x_2; 
x_1 = lean_unsigned_to_nat(2146959361u);
x_2 = lean_nat_to_int(x_1);
return x_2;
}
}
static lean_object* _init_l_ECycSIS_paramsQ1___closed__2() {
_start:
{
lean_object* x_1; lean_object* x_2; 
x_1 = lean_unsigned_to_nat(524288u);
x_2 = lean_nat_to_int(x_1);
return x_2;
}
}
static lean_object* _init_l_ECycSIS_paramsQ1___closed__3() {
_start:
{
lean_object* x_1; lean_object* x_2; lean_object* x_3; 
x_1 = l_ECycSIS_paramsQ1___closed__1;
x_2 = l_ECycSIS_paramsQ1___closed__2;
x_3 = lean_alloc_ctor(0, 2, 0);
lean_ctor_set(x_3, 0, x_1);
lean_ctor_set(x_3, 1, x_2);
return x_3;
}
}
static lean_object* _init_l_ECycSIS_paramsQ1() {
_start:
{
lean_object* x_1; 
x_1 = l_ECycSIS_paramsQ1___closed__3;
return x_1;
}
}
static lean_object* _init_l_ECycSIS_paramsQCRT___closed__1() {
_start:
{
lean_object* x_1; lean_object* x_2; 
x_1 = lean_cstr_to_nat("4608273696973897729");
x_2 = lean_nat_to_int(x_1);
return x_2;
}
}
static lean_object* _init_l_ECycSIS_paramsQCRT___closed__2() {
_start:
{
lean_object* x_1; lean_object* x_2; 
x_1 = lean_unsigned_to_nat(2u);
x_2 = lean_nat_to_int(x_1);
return x_2;
}
}
static lean_object* _init_l_ECycSIS_paramsQCRT___closed__3() {
_start:
{
lean_object* x_1; lean_object* x_2; lean_object* x_3; 
x_1 = l_ECycSIS_paramsQCRT___closed__1;
x_2 = l_ECycSIS_paramsQCRT___closed__2;
x_3 = lean_alloc_ctor(0, 2, 0);
lean_ctor_set(x_3, 0, x_1);
lean_ctor_set(x_3, 1, x_2);
return x_3;
}
}
static lean_object* _init_l_ECycSIS_paramsQCRT() {
_start:
{
lean_object* x_1; 
x_1 = l_ECycSIS_paramsQCRT___closed__3;
return x_1;
}
}
static lean_object* _init_l_ECycSIS_paramsQ2___closed__1() {
_start:
{
lean_object* x_1; lean_object* x_2; 
x_1 = lean_unsigned_to_nat(2146418689u);
x_2 = lean_nat_to_int(x_1);
return x_2;
}
}
static lean_object* _init_l_ECycSIS_paramsQ2___closed__2() {
_start:
{
lean_object* x_1; lean_object* x_2; 
x_1 = lean_unsigned_to_nat(16384u);
x_2 = lean_nat_to_int(x_1);
return x_2;
}
}
static lean_object* _init_l_ECycSIS_paramsQ2___closed__3() {
_start:
{
lean_object* x_1; lean_object* x_2; lean_object* x_3; 
x_1 = l_ECycSIS_paramsQ2___closed__1;
x_2 = l_ECycSIS_paramsQ2___closed__2;
x_3 = lean_alloc_ctor(0, 2, 0);
lean_ctor_set(x_3, 0, x_1);
lean_ctor_set(x_3, 1, x_2);
return x_3;
}
}
static lean_object* _init_l_ECycSIS_paramsQ2() {
_start:
{
lean_object* x_1; 
x_1 = l_ECycSIS_paramsQ2___closed__3;
return x_1;
}
}
lean_object* initialize_Init(uint8_t builtin, lean_object*);
lean_object* initialize_ECycSIS_ChamberUniqueness(uint8_t builtin, lean_object*);
static bool _G_initialized = false;
LEAN_EXPORT lean_object* initialize_ECycSIS_TwoCycleSoundness(uint8_t builtin, lean_object* w) {
lean_object * res;
if (_G_initialized) return lean_io_result_mk_ok(lean_box(0));
_G_initialized = true;
res = initialize_Init(builtin, lean_io_mk_world());
if (lean_io_result_is_error(res)) return res;
lean_dec_ref(res);
res = initialize_ECycSIS_ChamberUniqueness(builtin, lean_io_mk_world());
if (lean_io_result_is_error(res)) return res;
lean_dec_ref(res);
l_ECycSIS_paramsQ1___closed__1 = _init_l_ECycSIS_paramsQ1___closed__1();
lean_mark_persistent(l_ECycSIS_paramsQ1___closed__1);
l_ECycSIS_paramsQ1___closed__2 = _init_l_ECycSIS_paramsQ1___closed__2();
lean_mark_persistent(l_ECycSIS_paramsQ1___closed__2);
l_ECycSIS_paramsQ1___closed__3 = _init_l_ECycSIS_paramsQ1___closed__3();
lean_mark_persistent(l_ECycSIS_paramsQ1___closed__3);
l_ECycSIS_paramsQ1 = _init_l_ECycSIS_paramsQ1();
lean_mark_persistent(l_ECycSIS_paramsQ1);
l_ECycSIS_paramsQCRT___closed__1 = _init_l_ECycSIS_paramsQCRT___closed__1();
lean_mark_persistent(l_ECycSIS_paramsQCRT___closed__1);
l_ECycSIS_paramsQCRT___closed__2 = _init_l_ECycSIS_paramsQCRT___closed__2();
lean_mark_persistent(l_ECycSIS_paramsQCRT___closed__2);
l_ECycSIS_paramsQCRT___closed__3 = _init_l_ECycSIS_paramsQCRT___closed__3();
lean_mark_persistent(l_ECycSIS_paramsQCRT___closed__3);
l_ECycSIS_paramsQCRT = _init_l_ECycSIS_paramsQCRT();
lean_mark_persistent(l_ECycSIS_paramsQCRT);
l_ECycSIS_paramsQ2___closed__1 = _init_l_ECycSIS_paramsQ2___closed__1();
lean_mark_persistent(l_ECycSIS_paramsQ2___closed__1);
l_ECycSIS_paramsQ2___closed__2 = _init_l_ECycSIS_paramsQ2___closed__2();
lean_mark_persistent(l_ECycSIS_paramsQ2___closed__2);
l_ECycSIS_paramsQ2___closed__3 = _init_l_ECycSIS_paramsQ2___closed__3();
lean_mark_persistent(l_ECycSIS_paramsQ2___closed__3);
l_ECycSIS_paramsQ2 = _init_l_ECycSIS_paramsQ2();
lean_mark_persistent(l_ECycSIS_paramsQ2);
return lean_io_result_mk_ok(lean_box(0));
}
#ifdef __cplusplus
}
#endif
