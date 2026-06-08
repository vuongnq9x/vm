/* signvm_jni.c - JNI bridge for com.signvm.SignVM.
 *
 * Exposes the VM to Kotlin/Java: load a (possibly hardened) bytecode program,
 * run it over byte[] inputs with an optional key, and get the outputs back.
 * Errors are surfaced as IllegalStateException.
 */
#include <jni.h>
#include "signvm.h"
#include <stdlib.h>

static int jb_to_buf(JNIEnv *env, jbyteArray arr, uint8_t **out, size_t *len) {
    if (!arr) { *out = NULL; *len = 0; return 0; }
    jsize n = (*env)->GetArrayLength(env, arr);
    uint8_t *b = (uint8_t *)malloc((size_t)(n ? n : 1));
    if (!b) return -1;
    if (n) (*env)->GetByteArrayRegion(env, arr, 0, n, (jbyte *)b);
    *out = b; *len = (size_t)n;
    return 0;
}

static jbyteArray buf_to_jb(JNIEnv *env, const uint8_t *d, size_t n) {
    jbyteArray a = (*env)->NewByteArray(env, (jsize)n);
    if (a && n) (*env)->SetByteArrayRegion(env, a, 0, (jsize)n, (const jbyte *)d);
    return a;
}

static void throw_state(JNIEnv *env, const char *msg) {
    jclass c = (*env)->FindClass(env, "java/lang/IllegalStateException");
    if (c) (*env)->ThrowNew(env, c, msg);
}

JNIEXPORT jobjectArray JNICALL
Java_com_signvm_SignVM_nativeRun(JNIEnv *env, jclass cls,
                                 jbyteArray bytecode, jobjectArray inputs, jbyteArray key) {
    (void)cls;
    uint8_t *bc = NULL, *kb = NULL; size_t bclen = 0, klen = 0;
    if (jb_to_buf(env, bytecode, &bc, &bclen)) { throw_state(env, "oom"); return NULL; }
    jb_to_buf(env, key, &kb, &klen);

    jsize nin = inputs ? (*env)->GetArrayLength(env, inputs) : 0;
    sv_bytes *in = nin ? (sv_bytes *)calloc((size_t)nin, sizeof(sv_bytes)) : NULL;
    for (jsize i = 0; i < nin; i++) {
        jbyteArray e = (jbyteArray)(*env)->GetObjectArrayElement(env, inputs, i);
        jb_to_buf(env, e, &in[i].data, &in[i].len);
        if (e) (*env)->DeleteLocalRef(env, e);
    }

    char err[256];
    jobjectArray result = NULL;
    signvm_program *p = signvm_load_keyed(bc, bclen, klen ? kb : NULL, klen, err, sizeof err);
    if (!p) {
        throw_state(env, err);
    } else {
        sv_bytes out[16]; size_t nout = 0;
        int rc = signvm_run(p, in, (size_t)nin, NULL, out, 16, &nout, err, sizeof err);
        signvm_free(p);
        if (rc != SV_OK) {
            throw_state(env, err);
        } else {
            jclass bcls = (*env)->FindClass(env, "[B");
            result = (*env)->NewObjectArray(env, (jsize)nout, bcls, NULL);
            for (size_t i = 0; i < nout && result; i++) {
                jbyteArray a = buf_to_jb(env, out[i].data, out[i].len);
                (*env)->SetObjectArrayElement(env, result, (jsize)i, a);
                if (a) (*env)->DeleteLocalRef(env, a);
            }
            sv_bytes_free_all(out, nout);
        }
    }

    for (jsize i = 0; i < nin; i++) free(in[i].data);
    free(in); free(bc); free(kb);
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_com_signvm_SignVM_nativeProtect(JNIEnv *env, jclass cls,
                                     jbyteArray plain, jbyteArray key) {
    (void)cls;
    uint8_t *pb = NULL, *kb = NULL; size_t pl = 0, kl = 0;
    if (jb_to_buf(env, plain, &pb, &pl)) { throw_state(env, "oom"); return NULL; }
    jb_to_buf(env, key, &kb, &kl);

    uint8_t *out = NULL; size_t ol = 0; char err[256];
    jbyteArray res = NULL;
    if (signvm_protect(pb, pl, kb, kl, &out, &ol, err, sizeof err) != 0) throw_state(env, err);
    else res = buf_to_jb(env, out, ol);

    free(out); free(pb); free(kb);
    return res;
}
