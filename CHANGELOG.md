# Cambios

## 0.3.0 — 2026-12-21

- `mfa`: MFA opcional por usuario, apagado por defecto. TOTP (RFC 6238, ±1 paso, anti-repetición con
  `mfa_last_step`), QR en SVG (`segno`), 8 códigos de recuperación de un solo uso (guardados como
  SHA-256) y ticket firmado de 5 minutos entre la clave y el código.
- `altcha`: captcha por prueba de trabajo sin servicios externos (desafío HMAC, vencimiento,
  anti-repetición en memoria). Pensado para pedirse después de `UMBRAL_FALLOS` (2) fallos de login.
- `montar_ui` sirve también `/jz/seguridad.js` con `jzCaptcha(url)`.
- Nueva dependencia: `segno` (QR, Python puro). Las apps tienen que regenerar su lockfile.

## 0.2.0

- `ui`: sistema visual común (`suite.css`) servido en `/jz/suite.css`.
