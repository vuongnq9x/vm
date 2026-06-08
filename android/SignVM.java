package com.signvm;

/**
 * Thin Kotlin/Java front end for the native SignVM.
 *
 * Ship a compiled program (.svmb bytes, optionally hardened with a key via
 * {@link #nativeProtect}) and run it over ordered byte[] inputs:
 *
 * <pre>{@code
 *   byte[] program = loadAsset("api_sign.svmb");   // your compiled flow
 *   byte[] key     = BuildConfig.SIGN_KEY;          // null if not hardened
 *   byte[] sig = SignVM.sign(program, new byte[][]{
 *       "POST".getBytes(), "/v2/pay".getBytes(), ts.getBytes(), body
 *   }, key);
 * }</pre>
 */
public final class SignVM {
    static { System.loadLibrary("signvm"); }

    private SignVM() {}

    /** Run a program; returns every output buffer. Throws IllegalStateException on error. */
    public static native byte[][] nativeRun(byte[] bytecode, byte[][] inputs, byte[] key);

    /** Harden a plain container with a key (opcode permutation + constant
     *  obfuscation + code whitening + integrity tag). */
    public static native byte[] nativeProtect(byte[] plain, byte[] key);

    /** Convenience: run and return the first output (or null if there is none). */
    public static byte[] sign(byte[] bytecode, byte[][] inputs, byte[] key) {
        byte[][] out = nativeRun(bytecode, inputs, key);
        return (out != null && out.length > 0) ? out[0] : null;
    }
}
