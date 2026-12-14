<p align="center">
  <img src="assets/banner.svg" alt="prompt-shield banner" width="100%" />
</p>

<p align="center"><a href="README.md">English</a> | <b>Español</b></p>

---

**Escudo de seguridad offline y sin dependencias para apps con LLMs y agentes de código (Codex, Claude Code, Cursor, Gemini CLI).**

- Detecta ataques de **prompt injection**, caracteres **Unicode invisibles** y fugas de **API keys / JWT / correos**.
- **`prompt-shield redact`**: limpia Unicode oculto y enmascara secretos antes de enviar texto a cualquier IA.
- **`prompt-shield guard-cmd`**: bloquea comandos destructivos de agentes (`rm -rf /`, `curl | bash`, `git push --force main`) con código de salida `2`.

```bash
pip install git+https://github.com/wiss02/prompt-shield.git
prompt-shield guard-cmd "rm -rf /"
```

Licencia [MIT](LICENSE).
