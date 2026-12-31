# v3.3.1: light theme repair and email sign-in code fix

## Fixed
1. **Light and Custom themes:** the My account popup sections, the selected filter chip, the restore command box, toasts and the sidebar tooltip were near-black in Light mode. They now follow the theme (new variables `--inset`, `--chip-on`, `--pop`, `--pop-line`, `--onacc`). Custom-theme buttons pick dark or white text by contrast. The login page follows a light Custom theme. Dark and Custom set `color-scheme` so native dropdowns match.
2. **Administrator locked out by email codes:** emailed sign-in codes are now asked for only after the saved email settings have been shown to work (a successful connection check when settings are saved, or a successful Send test). Changing a mail field voids the proof. Saving broken settings now says so in the Alert settings window. On startup, an existing install re-checks its saved settings once.
3. If a previously working mail server goes down, sign-in still fails closed, but an administrator who typed the right password is told to use Send test or restart once with `EMAIL_LOGIN_CODE=off`.
4. Microsoft 365: a token response without an access token is now an error instead of a silent failure.

## Tests
New `test/emailverify.test.js`.
