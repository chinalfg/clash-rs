package com.github.clashrs;

import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;

import java.io.IOException;

/**
 * 可直接接入的 Android VpnService 示例：把整机 TCP/UDP 流量交给 dance-rs 内核。
 *
 * <p>使用方式：
 * <ol>
 *   <li>在 AndroidManifest.xml 中声明 {@code android.permission.BIND_VPN_SERVICE}
 *       与 {@code <service android:name="com.github.clashrs.ClashRsVpnService"
 *       android:permission="android.permission.BIND_VPN_SERVICE"
 *       android:exported="true"><intent-filter><action
 *       android:name="android.net.VpnService"/></intent-filter></service>}。</li>
 *   <li>启动前调用 {@code VpnService.prepare(context)} 获取用户授权。</li>
 *   <li>{@code startService(new Intent(context, ClashRsVpnService.class)
 *       .putExtra("config", yamlConfig))}。</li>
 * </ol>
 *
 * <p>配置中建议开启内置 DNS 并监听 {@code 10.0.0.1:53}，与下方 addDnsServer 对应：
 * <pre>
 * dns:
 *   enable: true
 *   listen: 10.0.0.1:53
 *   fake-ip: true
 * </pre>
 */
public class ClashRsVpnService extends VpnService {
    private ParcelFileDescriptor tunFd;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String config = intent != null ? intent.getStringExtra("config") : null;
        if (config == null || config.trim().isEmpty()) {
            stopSelf();
            return START_NOT_STICKY;
        }
        stopCore();
        try {
            Builder builder = new Builder()
                    .setSession("dance-rs")
                    .setMtu(1500)
                    .addAddress("10.0.0.1", 32)
                    .addRoute("0.0.0.0", 0)
                    .addDnsServer("10.0.0.1");
            // 排除本应用自身流量，避免出站连接被 VpnService 再次截获形成环回。
            builder.addDisallowedApplication(getPackageName());
            tunFd = builder.establish();
            if (tunFd == null) {
                stopSelf();
                return START_NOT_STICKY;
            }
            int port = ClashRs.startWithTun(config, tunFd.getFd());
            if (port < 0) {
                stopCore();
                stopSelf();
            }
        } catch (Exception e) {
            stopCore();
            stopSelf();
        }
        return START_STICKY;
    }

    private void stopCore() {
        ClashRs.stop();
        if (tunFd != null) {
            try {
                tunFd.close();
            } catch (IOException ignored) {
            }
            tunFd = null;
        }
    }

    @Override
    public void onDestroy() {
        stopCore();
        super.onDestroy();
    }
}
