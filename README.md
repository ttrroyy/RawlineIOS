<div align="center">

<img src="docs/icon.png" width="128" alt="Rawline">

# RawlineIOS

**iOS-клиент на ядрах sing-box и Xray**

<p>
<a href="https://www.apple.com/ios/"><img src="docs/badges/ios.svg" alt="iOS"></a>
<a href="https://www.apple.com/ipados/"><img src="docs/badges/ipados.svg" alt="iPadOS"></a>
<a href="https://www.swift.org"><img src="docs/badges/swift.svg" alt="Swift"></a>
<a href="https://go.dev"><img src="docs/badges/go.svg" alt="Go"></a>
<a href="https://github.com/SagerNet/sing-box"><img src="docs/badges/sing-box.svg" alt="sing-box"></a>
<a href="https://github.com/XTLS/Xray-core"><img src="docs/badges/xray.svg" alt="Xray"></a>
<a href="https://t.me/raw_comm"><img src="docs/badges/telegram.svg" alt="Telegram"></a>
</p>

</div>

Помимо стандартных протоколов sing-box и Xray поддерживает MRTT, qWDTT, CSQTT, WDTT Plus, FreeTurn, olcRTC, OpenFlux, DNSTT, VayDNS, SlipStream, MasterDNS, CottenDNS, Soar, S3 Bypass, AIVPN и обфускацию WireGuard (wg-obfuscator, Phobos, wgobfs) - с подписками, тестом пинга и раздельной маршрутизацией.

## Скачать

Сборки выходят в TestFlight. Нужен iPhone или iPad с iOS / iPadOS 16 или новее и приложение [TestFlight](https://apps.apple.com/app/testflight/id899247664); новые версии TestFlight ставит сам.

## Особенности

**Новые протоколы.** MRTT, qWDTT, CSQTT, WDTT Plus, FreeTurn, olcRTC, OpenFlux, DNS-туннели, S3 Bypass и AIVPN работают на оригинальных клиентах этих проектов, встроенных в приложение. Работают как обычные профили: с маршрутизацией, цепочками и тестом пинга.

**Профили аккаунтов.** Звонки для MRTT, qWDTT, CSQTT и WDTT Plus можно создавать автоматически.

**Деплой сервера.** Сервер MRTT, qWDTT, CSQTT или FreeTurn можно развернуть на VPS по SSH прямо из приложения, управлять клиентами и сразу получить ссылку или QR-код профиля. Сервером WDTT Plus можно управлять из приложения.

## Протоколы

| Тип | Протоколы |
|---|---|
| Стандартные | VLESS, VMess, Trojan, Shadowsocks, ShadowsocksR, SOCKS, HTTP(S), SSH |
| QUIC | Hysteria, Hysteria2, TUIC, MASQUE |
| VPN | WireGuard, AmneziaWG, OpenVPN, OpenConnect, SSTP, AIVPN |
| Другие прокси | ShadowTLS, NaïveProxy, AnyTLS, Mieru, Snell, Juicity, TrustTunnel |
| Звонки и WebRTC | MRTT, qWDTT, CSQTT, WDTT Plus, FreeTurn, olcRTC, OpenFlux |
| DNS-туннели | DNSTT, VayDNS, SlipStream, MasterDNS (и StormDNS), CottenDNS, Soar |
| Обфускация WireGuard | wg-obfuscator (маскировка STUN и MEDIA под видеозвонок), Phobos (STUN, MEDIA, TLS, режим SOCKS5), wgobfs |
| S3-хранилище | S3 Bypass |

Также поддерживаются пользовательские outbound, полные конфиги sing-box и Xray и цепочки прокси.

## Как добавить профиль

Кнопка «+» на главном экране: из буфера обмена, по QR-коду, из файла, по ссылке на подписку или вручную. Понимает ссылки всех перечисленных протоколов - в том числе `mrtt://`, `freeturn://`, `qwdtt://`, `csqtt://`, `olcrtc://`, `openflux://`, `dnst://`, `slipnet://`, `masterdns://`, `stormdns://`, `cottendns://`, `soar://` и `phobos://`, - а также JSON-конфиги sing-box и Xray (S3 Bypass импортируется из Xray-конфига с outbound `fedarisha`). Обфускатор WireGuard и ключ Phobos задаются и вручную, в редакторе профиля.

## Сборка

Приложение собирает CI на macOS: [`.github/workflows/ios.yml`](.github/workflows/ios.yml). Go-ядро и клиенты протоколов собираются в `RawlineCore.xcframework` ([`scripts/build_core_ios.sh`](scripts/build_core_ios.sh)) из закреплённых коммитов оригинальных репозиториев ([`scripts/prepare_core_ios.sh`](scripts/prepare_core_ios.sh)), Rust-клиенты - в отдельные фреймворки; проект Xcode генерируется из [`project.yml`](project.yml) через XcodeGen.

## Лицензия

[GPL-3.0](LICENSE). У клиентов сторонних протоколов свои лицензии.

## Благодарности

- Ядра: [SagerNet/sing-box](https://github.com/SagerNet/sing-box), [XTLS/Xray-core](https://github.com/XTLS/Xray-core), [RawlineCore](https://github.com/ttrroyy/Rawline)
- Основа клиента: [ThroneForAndroid](https://github.com/throneproj/ThroneForAndroid), [NekoBoxForAndroid](https://github.com/MatsuriDayo/NekoBoxForAndroid), [SagerNet](https://github.com/SagerNet/SagerNet)
- Звонки и WebRTC: [MRTT](https://github.com/ttrroyy/mrtt), [proxy-turn-vk-android](https://github.com/SpaceNeuroX/proxy-turn-vk-android), [amurcanov/csqtt](https://github.com/amurcanov/csqtt), [WDTT Plus](https://github.com/Ivan4537/WDTT-Plus), [free-turn-proxy](https://github.com/hackdiaz-dev/free-turn-proxy), [olcRTC](https://github.com/openlibrecommunity/olcrtc), [OpenFlux](https://github.com/p1neappleXpress/OpenFlux), [openflux-server](https://github.com/wlruscfd/openflux-server), [vk-turn-proxy-ios](https://github.com/anton48/vk-turn-proxy-ios)
- DNS-туннели: [dnstt](https://www.bamsoftware.com/software/dnstt/), [VayDNS](https://github.com/net2share/vaydns), [slipstream-rust](https://github.com/Mygod/slipstream-rust), [MasterDnsVPN](https://github.com/masterking32/MasterDnsVPN), [CottenDNS](https://github.com/TaJirax/cottenDNS), [Soar](https://github.com/getlantern/soar), [dnst-url-spec](https://github.com/net2share/dnst-url-spec), [SlipNet](https://github.com/anonvector/SlipNet), [WhiteDNS](https://github.com/WhiteDNS/WhiteDNS-Android)
- S3 Bypass и TrustTunnel: [s3-bypass](https://github.com/SpaceNeuroX/s3-bypass), [Xray-core-fedarisha](https://github.com/Fedarisha/Xray-core-fedarisha), [sing-trusttunnel](https://github.com/xchacha20-poly1305/sing-trusttunnel), [TrustTunnelClient](https://github.com/TrustTunnel/TrustTunnelClient)
- SSTP и AIVPN: [SwiftSSTP](https://github.com/alichdrdzn/swiftsstp), [AIVPN](https://github.com/infosave2007/aivpn)
- Обфускация WireGuard: [wg-obfuscator](https://github.com/ClusterM/wg-obfuscator), [Phobos](https://github.com/Ground-Zerro/Phobos), [xt_wgobfs](https://github.com/infinet/xt_wgobfs), [rs-wgobfs](https://github.com/infinet/rs-wgobfs)
- Прочее: [routeprofiles](https://github.com/throneproj/routeprofiles), [flag-icons](https://github.com/lipis/flag-icons), шрифт [Geologica](https://fonts.google.com/specimen/Geologica)

## Обсуждение и поддержка

[Группа в Telegram](https://t.me/raw_comm)

Понравилось - ставь ⭐ репозиторию: это помогает другим найти проект.
