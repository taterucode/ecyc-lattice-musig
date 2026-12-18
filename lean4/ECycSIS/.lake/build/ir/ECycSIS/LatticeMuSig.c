// Lean compiler output
// Module: ECycSIS.LatticeMuSig
// Imports: Init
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
static lean_object* l_BOX___closed__1;
LEAN_EXPORT lean_object* l_verifyBounded___boxed(lean_object*, lean_object*);
static lean_object* l_MFINAL___closed__1;
static lean_object* l_BETAFIXED___closed__1;
static lean_object* l_legacySlotpickRate___closed__1;
uint8_t lean_int_dec_le(lean_object*, lean_object*);
LEAN_EXPORT lean_object* l_iabs___boxed(lean_object*);
LEAN_EXPORT lean_object* l_legacySlotpickRate;
lean_object* lean_nat_to_int(lean_object*);
LEAN_EXPORT uint8_t l_verifyBounded(lean_object*, lean_object*);
LEAN_EXPORT lean_object* l_CHAMBERLOW;
LEAN_EXPORT lean_object* l_BOX;
LEAN_EXPORT lean_object* l_Q2;
static lean_object* l_legacySlotpickRate___closed__5;
lean_object* lean_int_mul(lean_object*, lean_object*);
static lean_object* l_Q2___closed__1;
static lean_object* l_legacySlotpickRate___closed__4;
LEAN_EXPORT lean_object* l_BETA;
LEAN_EXPORT lean_object* l_MFINAL;
LEAN_EXPORT lean_object* l_BETAFIXED;
uint8_t lean_int_dec_lt(lean_object*, lean_object*);
LEAN_EXPORT lean_object* l_Q1;
static lean_object* l_legacySlotpickRate___closed__3;
static lean_object* l_Q1___closed__1;
static lean_object* l_CHAMBERLOW___closed__1;
lean_object* lean_int_ediv(lean_object*, lean_object*);
LEAN_EXPORT lean_object* l_iabs(lean_object*);
static lean_object* l_BETA___closed__1;
lean_object* lean_int_neg(lean_object*);
static lean_object* l_legacySlotpickRate___closed__2;
static lean_object* l_iabs___closed__1;
static lean_object* _init_l_Q1___closed__1() {
_start:
{
lean_object* x_1; lean_object* x_2; 
x_1 = lean_unsigned_to_nat(2146959361u);
x_2 = lean_nat_to_int(x_1);
return x_2;
}
}
static lean_object* _init_l_Q1() {
_start:
{
lean_object* x_1; 
x_1 = l_Q1___closed__1;
return x_1;
}
}
static lean_object* _init_l_BOX___closed__1() {
_start:
{
lean_object* x_1; lean_object* x_2; 
x_1 = lean_unsigned_to_nat(320000u);
x_2 = lean_nat_to_int(x_1);
return x_2;
}
}
static lean_object* _init_l_BOX() {
_start:
{
lean_object* x_1; 
x_1 = l_BOX___closed__1;
return x_1;
}
}
static lean_object* _init_l_BETA___closed__1() {
_start:
{
lean_object* x_1; lean_object* x_2; 
x_1 = lean_unsigned_to_nat(24u);
x_2 = lean_nat_to_int(x_1);
return x_2;
}
}
static lean_object* _init_l_BETA() {
_start:
{
lean_object* x_1; 
x_1 = l_BETA___closed__1;
return x_1;
}
}
static lean_object* _init_l_BETAFIXED___closed__1() {
_start:
{
lean_object* x_1; lean_object* x_2; 
x_1 = lean_unsigned_to_nat(120u);
x_2 = lean_nat_to_int(x_1);
return x_2;
}
}
static lean_object* _init_l_BETAFIXED() {
_start:
{
lean_object* x_1; 
x_1 = l_BETAFIXED___closed__1;
return x_1;
}
}
static lean_object* _init_l_MFINAL___closed__1() {
_start:
{
lean_object* x_1; lean_object* x_2; 
x_1 = lean_unsigned_to_nat(960000u);
x_2 = lean_nat_to_int(x_1);
return x_2;
}
}
static lean_object* _init_l_MFINAL() {
_start:
{
lean_object* x_1; 
x_1 = l_MFINAL___closed__1;
return x_1;
}
}
static lean_object* _init_l_CHAMBERLOW___closed__1() {
_start:
{
lean_object* x_1; lean_object* x_2; 
x_1 = lean_unsigned_to_nat(32768u);
x_2 = lean_nat_to_int(x_1);
return x_2;
}
}
static lean_object* _init_l_CHAMBERLOW() {
_start:
{
lean_object* x_1; 
x_1 = l_CHAMBERLOW___closed__1;
return x_1;
}
}
static lean_object* _init_l_iabs___closed__1() {
_start:
{
lean_object* x_1; lean_object* x_2; 
x_1 = lean_unsigned_to_nat(0u);
x_2 = lean_nat_to_int(x_1);
return x_2;
}
}
LEAN_EXPORT lean_object* l_iabs(lean_object* x_1) {
_start:
{
lean_object* x_2; uint8_t x_3; 
x_2 = l_iabs___closed__1;
x_3 = lean_int_dec_lt(x_1, x_2);
if (x_3 == 0)
{
lean_inc(x_1);
return x_1;
}
else
{
lean_object* x_4; 
x_4 = lean_int_neg(x_1);
return x_4;
}
}
}
LEAN_EXPORT lean_object* l_iabs___boxed(lean_object* x_1) {
_start:
{
lean_object* x_2; 
x_2 = l_iabs(x_1);
lean_dec(x_1);
return x_2;
}
}
LEAN_EXPORT uint8_t l_verifyBounded(lean_object* x_1, lean_object* x_2) {
_start:
{
lean_object* x_3; uint8_t x_4; 
x_3 = l_iabs(x_2);
x_4 = lean_int_dec_le(x_3, x_1);
lean_dec(x_3);
return x_4;
}
}
LEAN_EXPORT lean_object* l_verifyBounded___boxed(lean_object* x_1, lean_object* x_2) {
_start:
{
uint8_t x_3; lean_object* x_4; 
x_3 = l_verifyBounded(x_1, x_2);
lean_dec(x_2);
lean_dec(x_1);
x_4 = lean_box(x_3);
return x_4;
}
}
static lean_object* _init_l_Q2___closed__1() {
_start:
{
lean_object* x_1; lean_object* x_2; 
x_1 = lean_unsigned_to_nat(2146418689u);
x_2 = lean_nat_to_int(x_1);
return x_2;
}
}
static lean_object* _init_l_Q2() {
_start:
{
lean_object* x_1; 
x_1 = l_Q2___closed__1;
return x_1;
}
}
static lean_object* _init_l_legacySlotpickRate___closed__1() {
_start:
{
lean_object* x_1; lean_object* x_2; 
x_1 = lean_unsigned_to_nat(76u);
x_2 = lean_nat_to_int(x_1);
return x_2;
}
}
static lean_object* _init_l_legacySlotpickRate___closed__2() {
_start:
{
lean_object* x_1; lean_object* x_2; 
x_1 = lean_unsigned_to_nat(10000u);
x_2 = lean_nat_to_int(x_1);
return x_2;
}
}
static lean_object* _init_l_legacySlotpickRate___closed__3() {
_start:
{
lean_object* x_1; lean_object* x_2; lean_object* x_3; 
x_1 = l_legacySlotpickRate___closed__1;
x_2 = l_legacySlotpickRate___closed__2;
x_3 = lean_int_mul(x_1, x_2);
return x_3;
}
}
static lean_object* _init_l_legacySlotpickRate___closed__4() {
_start:
{
lean_object* x_1; lean_object* x_2; 
x_1 = lean_unsigned_to_nat(81u);
x_2 = lean_nat_to_int(x_1);
return x_2;
}
}
static lean_object* _init_l_legacySlotpickRate___closed__5() {
_start:
{
lean_object* x_1; lean_object* x_2; lean_object* x_3; 
x_1 = l_legacySlotpickRate___closed__3;
x_2 = l_legacySlotpickRate___closed__4;
x_3 = lean_int_ediv(x_1, x_2);
return x_3;
}
}
static lean_object* _init_l_legacySlotpickRate() {
_start:
{
lean_object* x_1; 
x_1 = l_legacySlotpickRate___closed__5;
return x_1;
}
}
lean_object* initialize_Init(uint8_t builtin, lean_object*);
static bool _G_initialized = false;
LEAN_EXPORT lean_object* initialize_ECycSIS_LatticeMuSig(uint8_t builtin, lean_object* w) {
lean_object * res;
if (_G_initialized) return lean_io_result_mk_ok(lean_box(0));
_G_initialized = true;
res = initialize_Init(builtin, lean_io_mk_world());
if (lean_io_result_is_error(res)) return res;
lean_dec_ref(res);
l_Q1___closed__1 = _init_l_Q1___closed__1();
lean_mark_persistent(l_Q1___closed__1);
l_Q1 = _init_l_Q1();
lean_mark_persistent(l_Q1);
l_BOX___closed__1 = _init_l_BOX___closed__1();
lean_mark_persistent(l_BOX___closed__1);
l_BOX = _init_l_BOX();
lean_mark_persistent(l_BOX);
l_BETA___closed__1 = _init_l_BETA___closed__1();
lean_mark_persistent(l_BETA___closed__1);
l_BETA = _init_l_BETA();
lean_mark_persistent(l_BETA);
l_BETAFIXED___closed__1 = _init_l_BETAFIXED___closed__1();
lean_mark_persistent(l_BETAFIXED___closed__1);
l_BETAFIXED = _init_l_BETAFIXED();
lean_mark_persistent(l_BETAFIXED);
l_MFINAL___closed__1 = _init_l_MFINAL___closed__1();
lean_mark_persistent(l_MFINAL___closed__1);
l_MFINAL = _init_l_MFINAL();
lean_mark_persistent(l_MFINAL);
l_CHAMBERLOW___closed__1 = _init_l_CHAMBERLOW___closed__1();
lean_mark_persistent(l_CHAMBERLOW___closed__1);
l_CHAMBERLOW = _init_l_CHAMBERLOW();
lean_mark_persistent(l_CHAMBERLOW);
l_iabs___closed__1 = _init_l_iabs___closed__1();
lean_mark_persistent(l_iabs___closed__1);
l_Q2___closed__1 = _init_l_Q2___closed__1();
lean_mark_persistent(l_Q2___closed__1);
l_Q2 = _init_l_Q2();
lean_mark_persistent(l_Q2);
l_legacySlotpickRate___closed__1 = _init_l_legacySlotpickRate___closed__1();
lean_mark_persistent(l_legacySlotpickRate___closed__1);
l_legacySlotpickRate___closed__2 = _init_l_legacySlotpickRate___closed__2();
lean_mark_persistent(l_legacySlotpickRate___closed__2);
l_legacySlotpickRate___closed__3 = _init_l_legacySlotpickRate___closed__3();
lean_mark_persistent(l_legacySlotpickRate___closed__3);
l_legacySlotpickRate___closed__4 = _init_l_legacySlotpickRate___closed__4();
lean_mark_persistent(l_legacySlotpickRate___closed__4);
l_legacySlotpickRate___closed__5 = _init_l_legacySlotpickRate___closed__5();
lean_mark_persistent(l_legacySlotpickRate___closed__5);
l_legacySlotpickRate = _init_l_legacySlotpickRate();
lean_mark_persistent(l_legacySlotpickRate);
return lean_io_result_mk_ok(lean_box(0));
}
#ifdef __cplusplus
}
#endif
