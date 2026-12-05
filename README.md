# FiberGuard

[Русский](#-=RUS=-) | [English](#-=ENG=-)
# -=RUS=-

Легкий ASI-плагин, который исправляет сбои и зависания при загрузке некоторых уровней в игре "Боец спецназа ФСКН России"

## Что на самом деле делает скрипт?

Плагин исправляет ситуацию, при которой игровой код получает нулевой указатель (NULL) от функции ConvertThreadToFiber, а впоследствии передаёт его в SwitchToFiber.
Такая ситуация могла приводить к аварийному завершению игры во время загрузки сохранений и игровых уровней.

## Внимание

Я, тот кто создал этот репозиторий, очень плох в понимании машинного кода.
По этому для выявления проблемы и создания этого скрипта был использован ИИ (ChatGPT)

## История проблемы

Изначально я грешил на скрипты, которые открыто можно редачить с помощью блокнота. А именно из-за того что игра не успевает обработать одно и уже делает другое. Но я ошибся, исправления скриптом, давали ложный успех. Т.е. вроде исправилось, но на самом деле нет.
(Вернее исправление скрипта помогло лишь с одним уровнем)
И я решил подключить ИИ и проехаться по .exe файлу игры с помощью WinDbg. В деббагинге машинного кода я полный ноль, по этому тупо скопировал команду от ИИ, и ему отправлял вывод.
И 2 дня анализа выяснялась проблема. Но ИИ мне долго не давал ответа на исправления, ходя около да около вокруг проблемы. Проблема была известна, что в один момент игра записывала NULL при вызове ConvertThreadToFiber. Но именно что делать чтобы это исправить ИИ мне не давал. И я подумал использовать ASI Loader чтобы запустить отдельную dll. И ИИ мне предложил этот код для плагина. 
Я проверил, прошёл игру два раза. Вылетов не было.

## Логирование

FiberGuard может записывать логи, для вашего любопытства.
По умолчанию диагностические записи отключены.
Для включения логирования необходимо запустить игру с параметром: "-faberlog"

Например:
"fskn.exe -faberlog"

## Совместимость

Плагин протестирован и работает со [Steam версией игры](https://store.steampowered.com/app/3278750) с обновлении за 27 июня 2025 год (fskn.exe - SHA-256: 5FA40152E6D18C16A0381BB1CE31CD7B5EBEED8472E381904170CE235EE0C402 , Размер файла: 6844928 байт )

# -=ENG=-

A lightweight ASI plugin that fixes crashes and freezes when loading certain levels in the game "FSKN" ("Боец спецназа ФСКН России").

## What does the script actually do?

The plugin fixes a situation where the game code receives a null pointer (NULL) from the "ConvertThreadToFiber" function and later passes it to "SwitchToFiber". This could cause the game to crash while loading saves and game levels.

## Warning

I, the author of this repository, am very bad at understanding machine code. Because of that, AI (ChatGPT) was used to identify the problem and create this script.

## History of the problem

At first I blamed the scripts, which can be openly edited with Notepad. My theory was that the game didn't finish processing one thing before it started another. But I was wrong. Fixing the script gave a false success: it seemed to be fixed, but it wasn't. (More precisely, the script fix helped with only one level.)

So I decided to bring in AI and go through the game's .exe file with WinDbg. I'm a complete zero at debugging machine code, so I simply copied the commands from the AI and sent it the output.

The problem took 2 days of analysis to pin down. For a long time, though, the AI wouldn't give me a fix, circling around the problem. It was known that at one point the game stored NULL when calling "ConvertThreadToFiber". But the AI wouldn't tell me what to do to fix it. Then I thought of using an ASI Loader to run a separate DLL, and the AI suggested this code for the plugin.

I tested it and played through the game twice. There were no crashes.

## Logging

FiberGuard can write logs, if you're curious. Diagnostic logging is disabled by default. To enable logging, launch the game with the parameter "-faberlog".

For example: "fskn.exe -faberlog"

## Compatibility

The plugin has been tested and works with the [Steam version of the game](https://store.steampowered.com/app/3278750) with the update of June 27, 2025 (fskn.exe, SHA-256: 5FA40152E6D18C16A0381BB1CE31CD7B5EBEED8472E381904170CE235EE0C402, file size: 6844928 bytes).
