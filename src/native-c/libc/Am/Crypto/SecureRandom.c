#include <libc/core.h>
#include <Am/Crypto/SecureRandom.h>
#include <Am/Lang/UByte.h>
#include <Am/Lang/Array.h>
#include <libc/core_inline_functions.h>

#include <openssl/rand.h>

function_result Am_Crypto_SecureRandom__native_init_0(aobject * const this)
{
    function_result __result = { .has_return_value = false };
    if (this != NULL) { __increase_reference_count(this); }
__exit: ;
    if (this != NULL) { __decrease_reference_count(this); }
    return __result;
}

function_result Am_Crypto_SecureRandom__native_release_0(aobject * const this)
{
    function_result __result = { .has_return_value = false };
    return __result;
}

function_result Am_Crypto_SecureRandom__native_mark_children_0(aobject * const this)
{
    function_result __result = { .has_return_value = false };
    return __result;
}

function_result Am_Crypto_SecureRandom_bytes_0(unsigned int var_count)
{
    function_result __result = { .has_return_value = true };
    bool __returning = false;
    {
        aobject *out = __create_array(var_count, 1, &Am_Lang_Array_ta_Am_Lang_UByte, uchar_type);
        unsigned char *o = (unsigned char *) ((array_holder *) &out[1])->array_data;
        if (var_count > 0 && RAND_bytes(o, (int) var_count) != 1) {
            __decrease_reference_count(out);
            __throw_simple_exception("SecureRandom: the system has no random bytes to give", "in Am_Crypto_SecureRandom_bytes_0", &__result);
        } else {
            __result.return_value.flags = 0;
            __result.return_value.value.object_value = out;
        }
    }
__exit: ;
    return __result;
}
