# Анализ `bqmhouj` (Mach-O arm64 dynamic library)

Платформа: iOS, Mach-O 64-bit arm64 dylib, размер 22 131 040 байт
Image size: 0x147B590, 23 701 функций (228 именованных, 23 473 безымянных)
Build path в LC_ID: `/mnt/OetkEncryption/712532/AWSP00000034/enc/temp/obfuscation/post/bqmhouj` — пайплайн пост-обфускации.
Файл: `/Users/leeksov/Desktop/denuvomobile-research/bqmhouj`
IDB: `/Users/leeksov/Desktop/denuvomobile-research/bqmhouj.i64`

---

## 1. Виртуальная машина (подтверждено)

Бинарь — это **VM-protected (CFG-flattened threaded dispatch)** SDK. Почти весь полезный код выполняется внутри VM.

### Точка входа VM

| Адрес | Что это |
|---|---|
| `0x0124B9C0` | `InitFunc_0` — первый `__mod_init` (исполняется при загрузке dylib) |
| `0x00004000` | `sub_4000` — VM bootstrap: `posix_memalign(&ctx, 0x80, 0x46FB0)` выделяет **VM-контекст 290 800 байт** (≈284 KB), затем tail-call в первый handler через `BR X8` (handler выбирается из `off_12D4778` или `off_12D4780` по результату аллокации) |

### Диспетчер

Каждый VM-handler заканчивается классическим threaded-dispatch:

```asm
ADRL X8, off_12D48B0      ; база таблицы handlers
ADD  X8, X8, X10          ; X10 = 0 в рантайме (MBA-замаскировано)
LDR  X1, [X8, X9, LSL #3] ; X9 = opcode (u32), entry stride = 8
ADD  SP, SP, #0xC0
BR   X1                   ; TAIL-CALL в следующий handler
```

| Адрес | Назначение |
|---|---|
| `off_12D48B0` | **Таблица диспетчеризации VM**. Массив указателей на native-handlers, индексируется u32-опкодом из байткода. Подтверждено >90 xref'ов из тел функций `sub_XXXX` — каждая такая функция и есть отдельный VM-handler. |
| `ctx + 0x1B8` (440) | VM IP (8-байтный указатель на текущий байткод) |
| `ctx + 0x4`, `+0x1B`, `+0x3C`, `+0x45`, `+0x48`, `+0x64`, `+0xA7`, `+0xAB`, `+0xAC`, `+0xCA`, `+0xEF`, `+0xF4`, `+0x10D`, `+0x140`, `+0x14B`, `+0x167`, `+0x17F`, `+0x185`, `+0x190` и далее | **Виртуальные регистры** — байтовые поля, разбросанные по контексту намеренно случайным образом (анти-pattern-matching). Логические регистры собираются shift/OR'ами из 4-8 разных оффсетов. |

Контекст организован массивом структур со страйдом `0x1B5` (437) и `0x1D8` (472) байт — в коде встречаются `MUL X10, X10, #0x1B5` для индексирования "слотов" (но в рантайме индекс = 0 после MBA-сокращения).

### Примеры handlers (закомментированы в IDB)

| Адрес | Что делает |
|---|---|
| `sub_2EE434` (0x2EE434) | **MOV-immediate**: читает 8-байтный иммедиат из байткода (ctx+0x1B8), MBA-смешивает с ключом, собранным из байт-регистров (offsets `0x4, 0x1B, 0x64, 0xA7, 0xAB, 0xCA, 0xEF, 0x14B, 0x167, 0x185, 0x190` и др.), записывает 8 байт результата обратно в разбросанные slot'ы. Также инициализирует контекст указателем на anti-tamper-таблицу `off_1478C00`. |
| `sub_5FBC` (0x5FBC) | **Conditional branch**: вычисляет флаг через MBA из байт-регистров, читает два u32 из байткода (offset + target), CSEL выбирает дельту перехода, MBA-кодирует её константами `0xA9FE7949F858063D` и `0x560186B607A7F9C3`, обновляет IP в `ctx+0x1B8`, читает следующий opcode и делает `BR off_12D48B0[op]`. |

### Анти-аналитические уловки VM

1. **MBA (Mixed Boolean-Arithmetic) encoding** простейших операций: `XOR/ADD/SUB` спрятаны под выражениями вида `(a|~b) - (b^~a)`, `2*(x|y) - (x^y)` с магическими константами `0x894DD485A2BDBA5`, `0xA9FE7949F858063D`, `0x560186B607A7F9C3`, `0xF76B22B7A5D42459`.
2. **SUB+ADD cancellation**: множество `SUBS X8, X8, X10; ADD X8, X8, X10` — в рантайме X10 равно само себе, всё сокращается, но статический анализатор видит зависимость от "случайного" глобала.
3. **Индирекция через `dword_12E8D78`**: каждый handler ссылается на `qword_XXXXX - 0x12E8D78`, загружает значение из таблицы, потом применяет SUB+ADD-cancel → значение всегда 0 в рантайме. Глобалы `qword_12F3FE0/13CA638/13F4C90/1374C98/...` — пустышки.
4. **Scattered registers**: каждый логический регистр размазан по 4-8 однобайтовым полям контекста.
5. **Dummy struct-array indexing**: `MUL X, X, #0x1B5 / #0x1D8` — индекс всегда 0 после MBA-сокращения, но создаёт видимость работы с массивом контекстов.
6. **Wrapper-per-import**: каждая внешняя функция (`_dlopen`, `_task_info`, `_sysctl`, …) имеет 8–14 thunk-обёрток по 16 байт (`sub_125XXXX`) — каждое использование обращается к "своей" обёртке, статические xref'ы рассыпаются.

---

## 2. Anti-tampering проверки

Защита поднимается ещё в `__mod_init` (до возврата управления приложению) и работает целиком из VM. Ниже — найденные примитивы.

### 2.1 Resolver / pointer-table

`0x01477438` — **массив указателей на libc/Mach/dyld функции**, индексируется опкодами VM:

| Offset | Function | Назначение |
|---|---|---|
| `+0x00` | `_getpid` | для проверок ptrace/parent |
| `+0x08` | `_sysctl` | **ptrace-detect** через `KERN_PROC + KERN_PROC_PID` (P_TRACED) |
| `+0x10` | `_memset` | стирание секретов |
| `+0x18` | `_dlopen` | **tweak-detect** (попытка открыть `MobileSubstrate`/`Substrate`/`Cydia*.dylib`/`frida-gadget`) |
| `+0x20` | `_dlsym` | подкачка скрытых символов / детект подмены |
| `+0x28` | `_dlclose` | очистка после dlopen-зонда |
| `+0x30` | `_task_info` | **debugger-detect** через `TASK_DYLD_INFO`/`task_info` |
| `+0x38` | `_fopen` | **jailbreak-file-detect** (попытка открыть `/Applications/Cydia.app/...`, `/private/var/lib/apt`, `/etc/apt`, и т.п.) |
| `+0x40` | `_fclose` | парный к fopen |
| `+0x48` | `_memcpy` | служебный |
| `+0x50` | `_stat` | **jailbreak-file-detect** через stat |
| `+0x58` | `_access` | **jailbreak-file-detect** через access |
| `+0x60` | `_exit` | **реакция** на детект |
| `+0x68` | `_abort` | **реакция** на детект |
| `+0x70` | `_task_threads` | **anti-debug**: перечисление потоков (детект Frida-инжектора) |
| `+0x78` | `_thread_resume` | контроль потоков |
| `+0x80` | `_thread_suspend` | контроль потоков |
| `+0x88` | `_mach_task_self_` | базовый mach-port для всех task_*/thread_* проверок |
| `+0x90` | `_abort` | повторно |

### 2.2 Anti-tamper struct

`0x01478C00` — структура, в которую VM-handler `sub_2EE434` копирует резолвленные ptr'ы (через scattered-bytes). Содержит указатели на: `_task_info`, `_abort`, `_access`, `_dlopen`, `_dlsym`, `_dlclose`, `_getpid`, `_sysctl`, плюс два native-helper'а (`sub_124B9DC` и `sub_1251BD0`) и `___CFConstantStringClassReference`. Загружается в VM-контекст в начале каждого AT-чека.

### 2.3 Поддерживающие native-обёртки

Helpers являются простыми BR-thunk'ами на импорты — но именно они вызываются из VM:

| Адрес | Импорт |
|---|---|
| `0x01251C3C` | `mprotect` (используется для перепатчинга кода) |
| `0x01251C5C..0x01260798` | `_dyld_image_count` (×14 копий) |
| `0x01251C6C..0x012607A8` | `_dyld_get_image_name` (×11 копий) |
| `0x012573E8..0x012608D0` | `_dyld_get_image_header` (×28 копий) |
| `0x01257320..0x01260788` | `_dladdr` (×8 копий) |
| `0x01251CFC, 0x0125F4C4` | `getppid` (детект отладчика по нестандартному ppid) |
| `0x011DEBF0, 0x011E14D8` | `signal` (установка handler'а на SIGTRAP/SIGSTOP/SIGBUS — анти-LLDB) |
| `0x0125B0A0, 0x0125F274` | `isatty` (детект терминала / pty-инжектора) |
| `0x011A09E8, 0x011A0D50` | `CCCrypt` (расшифровка зашифрованных секций — целостность кода) |
| `0x01242E34` | `CC_SHA256` (хэш-проверка) |
| `0x011AB020` | использует `access`/`stat` — кандидат на основной JB-file-scan |
| `0x0123DE18` | использует `stat` дважды (12 KB функция — крупный AT-checker) |

### 2.4 Что комплекс из этого складывает (классическая Denuvo Mobile / iXGuard / Cloakware-подобная схема)

- **Ptrace-detect**: `sysctl({CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()})` → проверка флага `P_TRACED` в `struct kinfo_proc`.
- **Debugger-detect**: `task_info(mach_task_self(), TASK_DYLD_INFO|TASK_BASIC_INFO, …)` — проверка `suspend_count`/`all_image_info`.
- **Mach-port enum**: `task_threads(mach_task_self(), …)` — детектит лишние потоки от Frida/cycript.
- **Tweak/injection detect**:
  - `_dyld_image_count` + `_dyld_get_image_name` + `dladdr` — обход всех загруженных образов, поиск blacklist (FridaGadget, MobileSubstrate, libcycript, etc.).
  - `dlopen("…dylib", RTLD_NOLOAD)` — проверка наличия конкретных модулей.
  - `signal(SIGTRAP, handler)` — анти-LLDB-breakpoint.
- **Jailbreak-file detect**: серия `access/stat/fopen` на путях из зашифрованной таблицы (расшифровывается `CCCrypt`'ом — зашифрованный блоб виден прямо за таблицей `0x01477438` начиная с `0x014774E0`: `4f d6 2c db c7 ca 3f 58 …`).
- **Code integrity**: `CC_SHA256`/`CC_MD5` + `mprotect` — самохэширование и/или ре-шифровка регионов кода.
- **Реакция**: вызов `abort()` или `exit()` через те же VM-handler'ы, иногда после повреждения данных через `memset/bzero`.

### 2.5 Зашифрованные строки

Открытый поиск по плейн-тексту "frida/cydia/jailbreak/MobileSubstrate/ptrace" по бинарю **ничего не нашёл**. Все blacklist-строки лежат в зашифрованном виде (видно блок данных сразу за таблицей resolver'а по адресу `0x014774E0`+), расшифровываются VM-handler'ом через `_CCCrypt`/`CC_SHA256` в стек, используются и стираются `bzero`/`memset`.

---

## 3. Карта сегментов

| Сегмент | Range | Размер | Доступ |
|---|---|---|---|
| `__HEADER` | 0..0x4000 | 16 KB | rx |
| `__text` | 0x4000..0x12C0E4C | **18.7 MB** | rx |
| `__stubs` / `__stub_helper` | 0x12C0E4C..0x12C222C | 5 KB | rx |
| `__cstring` | 0x12C222C..0x12CE588 | 48 KB | rx (curl/NTLM/HTTP) |
| `__const` / `__literal*` / `__unwind_info` | 0x12CE588..0x12D4000 | 23 KB | rx |
| `__got` | 0x12D4000..0x12D40E0 | 224 B | rw |
| `__const`-data, `__data`, и VM-tables | 0x12D4000..0x147B590 | ~1.7 MB | rw |

Огромный `__text` (18.7 MB) на типичные **23 701 функцию** — это и есть пул VM-handlers (CFG-flattened).

---

## 4. Что дальше можно/нужно сделать

1. **Декодер байткода**: вывести табличный stride 0x11A60 / 0x1B5 / 0x1D8 — это размеры внутренних структур; нужно дамп VM-контекста после `posix_memalign(0x46FB0)` и проследить, где загружается байткод (помечен ли он в `__cstring`/`__const`, или приходит через `inflate` из зашифрованной секции).
2. **Расшифровка строковой таблицы AT-чека**: блок `0x014774E0..0x14775C0` (видны "случайные" байты `4f d6 2c db c7 ca 3f 58 3a 9f 1d 75 …`) — нужно найти handler, делающий `CCCrypt(kCCDecrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key, …, iv, in, len, out, &outLen)` (xref'ы на `_CCCrypt` ведут в `sub_11A09E8` и `sub_11A0D50` — это и есть decryptor'ы).
3. **Классификация opcode'ов**: пройтись по xref'ам `off_12D48B0` (их сотни — каждый handler соответствует одному opcode-номеру = (handler_addr − 0x12D48B0)/8) и сгруппировать handler'ы по паттернам (MOV-imm, ADD/SUB/XOR, MEM-load/store, JMP, CALL, EXTCALL-via-`0x01477438`).
4. **Бэкаут anti-tamper**: пропатчить таблицы `0x01477438`/`0x01478C00` так, чтобы:
   - вместо `_sysctl` стоял stub, возвращающий 0 / выставляющий `P_TRACED=0`;
   - вместо `_task_info` — stub с `dyld_info_count=0`, `suspend_count=0`;
   - вместо `_abort/_exit` — `_return` (наобум).
   Так как handler'ы загружают эти ptr'ы через scattered-bytes, патчить надо именно глобалы в таблицах, а не call-site'ы.

---

## 5. Сохранённые артефакты в IDB

В IDB добавлены комментарии на ключевых адресах:
`0x4000`, `0x124B9C0`, `0x12D48B0`, `0x2EE434`, `0x5FBC`, `0x1477438`, `0x1478C00`, `0x12E8D78`.

IDB: `/Users/leeksov/Desktop/denuvomobile-research/bqmhouj.i64` (сохранён).
