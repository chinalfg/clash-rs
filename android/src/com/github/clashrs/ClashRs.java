package com.github.clashrs;

/** dance-rs Rust 代理内核的 Android JNI 桥接。 */
public final class ClashRs {
    static {
        System.loadLibrary("dance_rs");
    }

    private ClashRs() {}

    /** 传入 Clash YAML 配置字符串，成功返回监听端口，失败返回 -1。 */
    public static native int start(String configYaml);

    /** 同时启动内核并接管 Android VpnService 的 tun fd。 */
    public static native int startWithTun(String configYaml, int tunFd);

    /** 停止内核，返回 0。 */
    public static native int stop();

    /** 返回内核版本字符串。 */
    public static native String version();
}
