//! 内置精简 GEOSITE 域名集（无需外部 dat 文件）。

/// 常见中国大陆服务域名后缀。
const CN_SUFFIXES: &[&str] = &[
    "baidu.com", "bdstatic.com", "bcebos.com", "baidubce.com",
    "qq.com", "tencent.com", "myqcloud.com", "qcloud.com", "gtimg.cn", "qpic.cn",
    "taobao.com", "tmall.com", "alicdn.com", "alibaba.com", "aliyun.com", "aliyuncs.com",
    "alipay.com", "alipayobjects.com", "amap.com", "dingtalk.com", "taobao.org",
    "jd.com", "jdcdn.com", "360buyimg.com",
    "163.com", "126.com", "netease.com", "127.net", "youdao.com",
    "sina.com.cn", "sina.cn", "weibo.com", "weibo.cn", "sinajs.cn",
    "bilibili.com", "biliapi.net", "bilivideo.com",
    "douyin.com", "bytedance.com", "toutiao.com", "bytecdn.cn", "byteimg.com",
    "zhihu.com", "zhihucdn.com",
    "csdn.net", "csdncdn.com",
    "xiaomi.com", "mi.com", "miui.com", "xiaoared.com",
    "huawei.com", "harmonyos.com",
    "meituan.com", "dianping.com", "meituancdn.com",
    "pinduoduo.com", "yangkeduo.com",
    "sohu.com", "ifeng.com", "cctv.com", "cntv.cn",
    "gov.cn", "edu.cn", "ac.cn", "org.cn", "com.cn", "net.cn",
    "chinamobile.com", "10086.cn", "chinanet.cn", "chinatelecom.cn", "unicom.cn", "10010.com",
    "jiasuhui.com", "wikipedia.org",
];

/// 常见广告/追踪域名后缀。
const ADS_SUFFIXES: &[&str] = &[
    "doubleclick.net", "googlesyndication.com", "googleadservices.com",
    "google-analytics.com", "adservice.google.com", "pagead2.googlesyndication.com",
    "ads.youtube.com", "amazon-adsystem.com", "adnxs.com", "criteo.com",
    "taboola.com", "outbrain.com", "scorecardresearch.com", "quantserve.com",
    "adsrvr.org", "rubiconproject.com", "pubmatic.com", "openx.net",
    "baidu.com/ad", "hm.baidu.com", "cnzz.com", "umeng.com",
];

fn suffix_matches(host: &str, suffix: &str) -> bool {
    host == suffix || host.ends_with(&format!(".{suffix}"))
}

/// 判断域名是否匹配内置 GEOSITE 分类。
pub fn matches(category: &str, host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let cat = category.trim().to_ascii_lowercase();
    match cat.as_str() {
        "cn" | "geolocation-cn" | "china" => CN_SUFFIXES.iter().any(|s| suffix_matches(&host, s)),
        "ads" | "category-ads" | "category-ads-all" => {
            ADS_SUFFIXES.iter().any(|s| suffix_matches(&host, s))
        }
        // 非中国站点：不在 CN 列表里即视为境外。
        "geolocation-!cn" | "non-cn" => !CN_SUFFIXES.iter().any(|s| suffix_matches(&host, s)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geosite_cn() {
        assert!(matches("cn", "www.baidu.com"));
        assert!(matches("CN", "mp.weixin.qq.com"));
        assert!(!matches("cn", "example.com"));
        assert!(matches("geolocation-!cn", "example.com"));
    }

    #[test]
    fn geosite_ads() {
        assert!(matches("category-ads-all", "pagead2.googlesyndication.com"));
        assert!(!matches("ads", "example.com"));
    }
}
