WGT Master 0.7.3
Author: Ol.Bzp

Installs .wgt apps on Samsung TVs from a Windows computer or a phone.
The program opens in Ukrainian. For English press "EN" at the top of the window.

1. Unpack the archive and start WGT-Master.exe (Windows 10 or 11, 64-bit).
2. If Windows shows a blue window: "More info" -> "Run anyway".
   The program has no digital signature yet.
3. Choose your TV. If it is not ready, follow the steps on the screen.
4. Choose a .wgt file and press the install button.
5. If something fails, press "Copy report" and add it to a report here:
   https://github.com/Ol-Bzp/wgt-master/issues

Tested on TVs up to 2021. Newer models need further testing. This program is
unofficial and not affiliated with Samsung.

Control from a phone: press "Control from phone" and scan the QR code. No app is
needed. The phone and the computer must be on the same home network. If Windows
asks about network access, allow it for private networks. Tested in Chrome on
Android; allow "Nearby devices" if Android asks. The connection is not encrypted,
so do not use it on public networks.

A Samsung account is needed only for TVs with Tizen 7 or newer, for unsigned files,
or if the TV refused the file's signature. You enter the password only on Samsung's
website. Samsung receives the TV's code (DUID) and your email address.

The certificate and its key stay on this computer: %AppData%\WGT-Master
Do not share that folder.

Source code and new versions: https://github.com/Ol-Bzp/wgt-master
