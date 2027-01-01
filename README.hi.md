# 🧩 Node-Configs

[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Español](README.es.md) | [Português](README.pt.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Русский](README.ru.md) | **हिन्दी** | [🌐 Auto](https://looomix.github.io/Node-Configs/)

<p align="center">
  <img src="https://img.shields.io/github/actions/workflow/status/looomix/Node-Configs/main.yml?style=flat-square&label=update" alt="Update" />
  <img src="https://img.shields.io/badge/nodes-10230-blue?style=flat-square" alt="Nodes" />
  <img src="https://img.shields.io/github/last-commit/looomix/Node-Configs?style=flat-square" alt="Last Commit" />
</p>

<p align="center">
  सार्वजनिक प्रॉक्सी नोड्स एकत्र कर उन्हें आयात-योग्य <b>Clash / mihomo</b> कॉन्फ़िगरेशन में बदलता है<br>
  हर 12 घंटे में स्वतः अपडेट · अंतिम अपडेट <b>2027-01-01 14:26</b><br>
  <sub>नवीनतम TCP जाँच: 10411 में से 10038 उपलब्ध (<b>96%</b>), 177 अस्वीकृत पते हटाए गए</sub>
</p>

> **उपयोग से पहले [अस्वीकरण](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md) पढ़ें।**
> यह प्रोजेक्ट केवल डेटा एकत्र करता और प्रारूप बदलता है। यह कोई नोड संचालित नहीं करता, कोई शुल्क नहीं लेता और **किसी भी प्रकार की वारंटी नहीं देता**;
> सार्वजनिक रूप से प्रकाशित नोड अज्ञात तृतीय पक्ष द्वारा संचालित होते हैं, जो आपके ट्रैफ़िक को लॉग, बदल या इंजेक्ट कर सकते हैं।
> **इन नोड्स का उपयोग ऑनलाइन बैंकिंग, भुगतान प्रणाली, सरकारी सेवाओं, कॉर्पोरेट इंट्रानेट या किसी भी संवेदनशील प्रणाली में लॉगिन के लिए न करें।**

## सदस्यता (सब्सक्रिप्शन)

लिंक को अपने क्लाइंट के "सदस्यता / रिमोट कॉन्फ़िग" फ़ील्ड में पेस्ट करें।

| क्लाइंट | लिंक | टिप्पणियाँ |
|:---|:---|:---|
| **Clash / mihomo** | [`config.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) · [Mirror](https://gh-proxy.com/https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml) | नोड्स + प्रॉक्सी समूह + चीन के लिए प्रत्यक्ष नियम |
| **v2rayN / v2rayNG** | [`AllProtocols.txt`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.txt) · [`base64`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/protocols/AllProtocols.b64.txt) | कच्चे शेयर लिंक (Karing / Hiddify के साथ भी काम करता है) |
| **लाइट** (3110) | [`light.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/light.yaml) | केवल hy2 / tuic / vless-reality |
| **कम विलंब** (200) | [`fast.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/fast.yaml) | नवीनतम TCP हैंडशेक के अनुसार सबसे तेज़ नोड्स |

केवल नोड्स, कोई नियम नहीं: [`proxies.yaml`](https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/proxies.yaml) को `proxy-provider` के रूप में उपयोग करें।

> यदि `raw.githubusercontent.com` पर `EOF` / `connection reset` आए, तो ऊपर तालिका में दिए मिरर पते का उपयोग करें।

## क्लाइंट सेटिंग्स

- पोर्ट `7890`, कंट्रोल पैनल `127.0.0.1:9090`. समूह: `🚀 Proxy` (मैन्युअल चयन), `♻️ Auto` (वैश्विक स्पीड टेस्ट सबसे तेज़ चुनता है) और क्षेत्रीय समूह (जैसे `🇭🇰 HK`, पर्याप्त नोड होने पर ही दिखते हैं)।

> कॉन्फ़िगरेशन में <b>588</b> `network: xhttp` नोड हैं, जिनके लिए mihomo ≥ 1.19 (Clash Verge Rev 1.7+ / FlClash 0.8+) आवश्यक है। पुराने संस्करण `unsupported network` के साथ पूरा कॉन्फ़िगरेशन अस्वीकार कर देंगे; लाइट संस्करण का उपयोग करें।

## आउटपुट फ़ाइलें

| पथ | सामग्री |
|:---|:---|
| `configs/clash/config.yaml` | पूरा कॉन्फ़िगरेशन |
| `configs/clash/{light,fast}.yaml` | लाइट / कम विलंब संस्करण |
| `configs/clash/proxies.yaml` | केवल नोड्स; `proxy-provider` के रूप में उपयोगी |
| `configs/clash/split/` | प्रोटोकॉल के अनुसार विभाजन, प्रति फ़ाइल ≤300 नोड |
| `configs/protocols/` | प्रोटोकॉल के अनुसार समूहित कच्चे शेयर लिंक |
| `configs/status.json` · `configs/index.json` | जाँच परिणाम · नोड और क्षेत्र आँकड़े |

## अपडेट तंत्र

`Files/urls.txt` प्राप्त करें → `Files/key.json` से लिंक निकालें → पार्स और डुप्लिकेट हटाएँ → TCP जाँच → mihomo फ़ील्ड व्हाइटलिस्ट से कॉन्फ़िगरेशन बनाएँ।

> WARP MASQUE (`type: masque`) नोड एक निजी एंडपॉइंट से अलग से वितरित होते हैं और इस रिपॉज़िटरी का हिस्सा **नहीं** हैं; यहाँ GitHub से कुछ भी स्क्रैप या सर्व नहीं किया जाता।

हर कमिट से पहले `pytest`, `check_config.py` और वास्तविक mihomo कोर लोड जाँच चलती है; कोई भी चरण विफल होने पर कमिट नहीं होता। यदि कार्यशील नोड्स की संख्या पिछले रन से 40% से अधिक गिर जाए, तो स्रोत दोषपूर्ण माने जाते हैं और कोई फ़ाइल लिखे बिना रन विफल हो जाता है।

## अस्वीकरण

**यह प्रोजेक्ट केवल सार्वजनिक डेटा एकत्र करता है और प्रारूप बदलता है**: यह कोई नोड या नेटवर्क चैनल संचालित, होस्ट या प्रदान नहीं करता और कोई शुल्क नहीं लेता। सभी आउटपुट इंटरनेट पर सार्वजनिक तृतीय-पक्ष स्रोतों से लिए गए हैं और किसी सुरक्षा ऑडिट से नहीं गुजरे हैं।

यह प्रोजेक्ट "जैसा है" प्रदान किया गया है, **बिना किसी स्पष्ट या निहित वारंटी के**, और नोड्स के उपयोगी, सुरक्षित, स्थिर या निरंतर अपडेट होने की गारंटी नहीं देता। इस पृष्ठ और `configs/status.json` में उपलब्धता दर केवल एक जाँच बिंदु के एक क्षण के TCP हैंडशेक का परिणाम है और **इसका अर्थ नहीं कि नोड्स उपयोगी हैं**।

इसका उपयोग केवल **अपने क्षेत्राधिकार के कानूनों और विनियमों (सीमा-पार नेटवर्किंग और साइबर सुरक्षा सहित) का पालन करते हुए** करें; सभी परिणामों की ज़िम्मेदारी आपकी है। यह प्रोजेक्ट नाबालिगों के लिए नहीं है।

पूर्ण शर्तों — बौद्धिक संपदा और पुनर्वितरण प्रतिबंध, तृतीय-पक्ष स्रोत सूचनाएँ, सुरक्षा और गोपनीयता जोखिम प्रकटीकरण, दायित्व की सीमा और उसकी कानूनी सीमाएँ, तथा नोटिस और हटाने की प्रक्रिया — के लिए [`DISCLAIMER.md`](https://github.com/looomix/Node-Configs/blob/main/DISCLAIMER.md) देखें। **इस प्रोजेक्ट का उपयोग, क्लोन, सदस्यता या पहुँच इसकी सभी शर्तों की स्वीकृति मानी जाती है।**

समस्याएँ [Issues](https://github.com/looomix/Node-Configs/issues) के माध्यम से बताएँ।

---

<sub>अनुवाद मशीन-जनित हैं; विवाद की स्थिति में अंग्रेज़ी संस्करण मान्य होगा।</sub>
