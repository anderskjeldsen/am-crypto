#include <libc/core.h>
#include <Am/Crypto/Aes256Gcm.h>
#include <amigaos/Am/Crypto/Aes256Gcm.h>
#include <Am/Lang/ClassRef.h>
#include <Am/Lang/UByte.h>
#include <Am/Lang/Array.h>
#include <Am/Lang/Object.h>
#include <libc/core_inline_functions.h>

// AmigaOS m68k AES-256-GCM over AmiSSL's EVP - the twin of
// libc/Am/Crypto/Aes256Gcm.c (see there). C89: locals at the top of
// each block.

#include <amigaos/am_crypto_amissl_init.h>
#include <openssl/evp.h>
#include <string.h>

function_result Am_Crypto_CryptoPrivate_f_openSslInitialized_0(void);
function_result Am_Crypto_CryptoPrivate_f_setOpenSslInitialized_0(void);

static int gcm_ensure_amissl(function_result * const result, const char * const site) {
    function_result openssl_state = Am_Crypto_CryptoPrivate_f_openSslInitialized_0();
    if (!openssl_state.return_value.value.bool_value) {
        if (!am_crypto_amissl_ensure_initialised()) {
            __throw_simple_exception("Failed to initialise AmiSSL", site, result);
            return 0;
        }
        Am_Crypto_CryptoPrivate_f_setOpenSslInitialized_0();
    }
    if (!am_crypto_amissl_ensure_initialised_for_current_task()) {
        __throw_simple_exception("Failed per-task AmiSSL init", site, result);
        return 0;
    }
    return 1;
}

function_result Am_Crypto_Aes256Gcm__native_init_0(aobject * const this)
{
    function_result __result = { .has_return_value = false };
    if (this != NULL) { __increase_reference_count(this); }
__exit: ;
    if (this != NULL) { __decrease_reference_count(this); }
    return __result;
}

function_result Am_Crypto_Aes256Gcm__native_release_0(aobject * const this)
{
    function_result __result = { .has_return_value = false };
    return __result;
}

function_result Am_Crypto_Aes256Gcm__native_mark_children_0(aobject * const this)
{
    function_result __result = { .has_return_value = false };
    return __result;
}

#define GCM_TAG 16

static const unsigned char gcm_none = 0;

static const unsigned char * gcm_data(aobject *a) {
    array_holder *h = (array_holder *) &a[1];
    return h->size ? (const unsigned char *) h->array_data : &gcm_none;
}

static unsigned int gcm_size(aobject *a) {
    return ((array_holder *) &a[1])->size;
}

/* out must hold the plaintext length + 16. Returns 1 on success. */
static int gcm_seal(const unsigned char *key, const unsigned char *nonce,
                    const unsigned char *in, int in_len, const unsigned char *aad, int aad_len, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx;
    int len = 0, ok = 0;
    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) return 0;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1
        && EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) == 1
        && (aad_len == 0 || EVP_EncryptUpdate(ctx, NULL, &len, aad, aad_len) == 1)
        && (in_len == 0 || EVP_EncryptUpdate(ctx, out, &len, in, in_len) == 1)
        && EVP_EncryptFinal_ex(ctx, out + in_len, &len) == 1
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, GCM_TAG, out + in_len) == 1) {
        ok = 1;
    }
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

/* in holds ciphertext + tag; out must hold in_len - 16. Returns 1 when
   the tag matches. */
static int gcm_open(const unsigned char *key, const unsigned char *nonce,
                    const unsigned char *in, int in_len, const unsigned char *aad, int aad_len, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx;
    int len = 0, ok = 0;
    int ct_len = in_len - GCM_TAG;
    unsigned char tag[GCM_TAG];
    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) return 0;
    memcpy(tag, in + ct_len, GCM_TAG);
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1
        && EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) == 1
        && (aad_len == 0 || EVP_DecryptUpdate(ctx, NULL, &len, aad, aad_len) == 1)
        && (ct_len == 0 || EVP_DecryptUpdate(ctx, out, &len, in, ct_len) == 1)
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, GCM_TAG, tag) == 1
        && EVP_DecryptFinal_ex(ctx, out + ct_len, &len) == 1) {
        ok = 1;
    }
    EVP_CIPHER_CTX_free(ctx);
    if (!ok && ct_len > 0) memset(out, 0, ct_len);
    return ok;
}

static aobject * gcm_new_array(unsigned int size) {
    return __create_array(size, 1, &Am_Lang_Array_ta_Am_Lang_UByte, uchar_type);
}

function_result Am_Crypto_Aes256Gcm_encryptNative_0(aobject * var_key, aobject * var_nonce, aobject * var_plaintext, aobject * var_aad)
{
    function_result __result = { .has_return_value = true };
    bool __returning = false;
    if (var_key != NULL) { __increase_reference_count(var_key); }
    if (var_nonce != NULL) { __increase_reference_count(var_nonce); }
    if (var_plaintext != NULL) { __increase_reference_count(var_plaintext); }
    if (var_aad != NULL) { __increase_reference_count(var_aad); }
    if (gcm_ensure_amissl(&__result, "in Am_Crypto_Aes256Gcm_encryptNative_0")) {
        unsigned int n;
        aobject *out;
        unsigned char *o;
        n = gcm_size(var_plaintext);
        out = gcm_new_array(n + GCM_TAG);
        o = (unsigned char *) ((array_holder *) &out[1])->array_data;
        if (!gcm_seal(gcm_data(var_key), gcm_data(var_nonce), gcm_data(var_plaintext), (int) n,
                      gcm_data(var_aad), (int) gcm_size(var_aad), o)) {
            __decrease_reference_count(out);
            __throw_simple_exception("AES-256-GCM encryption failed", "in Am_Crypto_Aes256Gcm_encryptNative_0", &__result);
        } else {
            __result.return_value.flags = 0;
            __result.return_value.value.object_value = out;
        }
    }
__exit: ;
    if (var_aad != NULL) { __decrease_reference_count(var_aad); }
    if (var_plaintext != NULL) { __decrease_reference_count(var_plaintext); }
    if (var_nonce != NULL) { __decrease_reference_count(var_nonce); }
    if (var_key != NULL) { __decrease_reference_count(var_key); }
    return __result;
}

function_result Am_Crypto_Aes256Gcm_decryptNative_0(aobject * var_key, aobject * var_nonce, aobject * var_sealed, aobject * var_aad)
{
    function_result __result = { .has_return_value = true };
    bool __returning = false;
    if (var_key != NULL) { __increase_reference_count(var_key); }
    if (var_nonce != NULL) { __increase_reference_count(var_nonce); }
    if (var_sealed != NULL) { __increase_reference_count(var_sealed); }
    if (var_aad != NULL) { __increase_reference_count(var_aad); }
    if (gcm_ensure_amissl(&__result, "in Am_Crypto_Aes256Gcm_decryptNative_0")) {
        unsigned int n;
        aobject *out;
        unsigned char *o;
        n = gcm_size(var_sealed);
        out = gcm_new_array(n - GCM_TAG);
        o = (unsigned char *) ((array_holder *) &out[1])->array_data;
        if (!gcm_open(gcm_data(var_key), gcm_data(var_nonce), gcm_data(var_sealed), (int) n,
                      gcm_data(var_aad), (int) gcm_size(var_aad), o)) {
            __decrease_reference_count(out);
            __throw_simple_exception("AES-256-GCM: the data does not match its tag (wrong key, or changed)", "in Am_Crypto_Aes256Gcm_decryptNative_0", &__result);
        } else {
            __result.return_value.flags = 0;
            __result.return_value.value.object_value = out;
        }
    }
__exit: ;
    if (var_aad != NULL) { __decrease_reference_count(var_aad); }
    if (var_sealed != NULL) { __decrease_reference_count(var_sealed); }
    if (var_nonce != NULL) { __decrease_reference_count(var_nonce); }
    if (var_key != NULL) { __decrease_reference_count(var_key); }
    return __result;
}
