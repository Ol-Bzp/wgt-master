# WGT Master

[Українська](README.md) | **English**

A Windows program that installs `.wgt` apps on Samsung (Tizen) TVs. It finds the TV on your home network, shows what to turn on, and installs the file. You can control it from the computer or from a phone.

### [Download the latest version](https://github.com/Ol-Bzp/wgt-master/releases/latest)

![List of TVs](docs/1-tv-en.png)

> [!NOTE]
> Tested on TVs up to 2021. Newer models need further testing. If you have a newer TV, please [tell us whether it worked](https://github.com/Ol-Bzp/wgt-master/issues/new/choose).

## How to use it

The program opens in Ukrainian. For English, press **EN** at the top of the window.

1. Download `WGT-Master.zip`, unpack it and start `WGT-Master.exe`. You need Windows 10 or 11 (64-bit).
2. If Windows shows a blue window, press "More info", then "Run anyway". It appears because the program has no paid digital signature yet.
3. Choose your TV. If it is not ready, the program shows step by step what to press on the remote.
4. Choose a `.wgt` file and press "Install on TV".

The TV and the computer must be connected to the same router. One can use a cable and the other Wi-Fi.

<details>
<summary>More screenshots</summary>

![Chosen file](docs/2-app-en.png)
![App installed](docs/3-done-en.png)

</details>

## Control from a phone

Press "Control from phone" and scan the QR code. Everything then happens in the phone's browser, no app needed. The program must stay open on the computer.

Tested in Chrome on Android. If Android asks about "Nearby devices", allow it: without it the browser cannot reach the computer. The connection is not encrypted, so use it only on your home network.

## When a Samsung account is needed

- for TVs with Tizen 7 or newer;
- for unsigned files;
- if the TV refused the file's signature.

You enter the password only on Samsung's website; the program never sees it. To issue the certificate, Samsung receives the TV's code (DUID) and your email address.

The certificate and its key are stored on your computer in `%AppData%\WGT-Master`. **Never share that folder or attach it to a bug report.**

## Something does not work

[Open an issue](https://github.com/Ol-Bzp/wgt-master/issues/new/choose) in Ukrainian or English. Give your TV model and add the report from the "Copy report" button: it contains no DUID or IP addresses. Common questions are answered in the program under "Help".

If an app installed but does not work properly itself, please contact its author. WGT Master only installs files and does not include other people's apps.

## For developers

Written in Go with no third-party libraries. To build the archive:

```sh
sh build.sh
```

You need Go 1.24 or newer and `zip`. To test without a TV, use the simulator in `cmd/faketv`.

## Author and license

Author: **Ol.Bzp**. License: [MIT](LICENSE).

Some compatibility rules, the Samsung certificate procedure and its issuer files come from [Apps2Samsung](https://github.com/Apps2Samsung/Apps2Samsung) 3.2.1 (MIT); see [THIRD-PARTY.txt](THIRD-PARTY.txt).

This program is unofficial and not affiliated with Samsung. Samsung and Tizen are trademarks of their respective owners.
