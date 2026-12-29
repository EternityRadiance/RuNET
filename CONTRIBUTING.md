# Участие в разработке RuNET

## Ветки

- `main` — стабильная ветка: сюда попадают только проверенные изменения (первая версия отмечена тегом `v0.1.0`).
- Вся работа ведётся в отдельных ветках от `main`:
  - `fix/<краткое-имя>` — исправление ошибок (например, `fix/cgnat-punch-timeout`);
  - `feature/<краткое-имя>` — новая функциональность (например, `feature/ipv6-endpoints`);
  - `chore/<краткое-имя>` — инфраструктура, документация, рефакторинг.
- Одна ветка — одна задача. После проверки ветка вливается в `main` (pull request или fast-forward merge), затем удаляется.

```powershell
git switch main
git pull
git switch -c fix/short-name
# ... правки ...
go test ./...
git add -A
git commit -m "fix: короткое описание"
git push -u origin fix/short-name
```

## Сборка и проверки

Go 1.27+ (модуль `runet`, Windows amd64):

```powershell
go vet ./...
go test -count=1 ./...
go build -ldflags="-H windowsgui" -o runet.exe ./cmd/app
```

Перед коммитом должны проходить `gofmt` (файлы отформатированы), `go vet ./...` и все тесты. Тесты лежат в `/tests` (плюс небольшие модульные тесты в `internal/crypto` и `internal/tunnel`); сетевые тесты работают на loopback и не требуют интернета, реальный STUN проверяется утилитой `go run ./cmd/stuncheck`.

Установщик — отдельный вложенный Go-модуль `installer/` (в корневой `./...` не входит). Его payload (`installer/payload/runet.exe.gz`) генерируется скриптом `scripts/package.ps1` и в git не хранится. Полная сборка релиза (portable ZIP + setup EXE в `dist/`):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\package.ps1 -Version 0.1.0
```

## Правила

- Не коммитить сборки (`runet.exe`, `*.exe`), логи (`logs/`), `config.dat` и временные файлы — они перечислены в `.gitignore`.
- Не менять протокольные константы `MCP2P1.`, `MCP2PCF1`, контексты подписи/HKDF `mc-p2p/...` и энтропию DPAPI без отдельного решения: это сломает совместимость уже выданных приглашений и существующих `config.dat`.
- Сетевые и криптографические изменения сопровождать тестами в `/tests`.
- Сообщения коммитов — в стиле Conventional Commits: `fix: ...`, `feat: ...`, `docs: ...`, `chore: ...`, `test: ...`.
- В GUI-строках и логах сохранять понятный пользователю русский язык; новые предупреждения дублировать в диагностический лог.
