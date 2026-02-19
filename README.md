# Joomla Finder (DE Region)

Web-Tool, das Google-Suchergebnisse für `Region + Suchbegriff` einsammelt und auf veraltete Joomla-Versionen prüft.

## Start

```bash
python3 app.py
```

Dann im Browser öffnen: `http://localhost:8000`

## Wichtige Hinweise

- Google kann Requests blockieren (Captcha / Rate-Limits).
- Erkennung ist heuristisch (mögliche False-Positives/Negatives).
- Nur für autorisierte Sicherheitsprüfungen verwenden.
