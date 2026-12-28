# Как обучена модель анализа

Для работы сервера обучение не нужно: готовые веса скачиваются по инструкции в [../README.md](../README.md).
Эта папка нужна, чтобы проверить нашу модель, повторить обучение или дообучить её на своих примерах.

## Из чего состоит модель

- **Основа**: [SkillScreen-2B-Package](https://huggingface.co/SkillScreen/SkillScreen-2B-Package), выпуск `v0.1.0`,
  лицензия Apache-2.0. Её веса мы не меняли.
- **Наша часть**: адаптер LoRA на 8,8 МБ. Он обучен за девять раундов: каждый начинается с адаптера предыдущего.
  В итоговую модель входит среднее адаптеров раундов 8 и 9.

| Раунд | Файл с примерами | Примеров | Вредных | `--rate` | `--minutes` | Заняло, минут |
| --- | --- | ---: | ---: | --- | ---: | ---: |
| 1 | `round-01.jsonl` | 9756 | 2308 | `1e-4` | без предела | нет записи |
| 2 | `round-02.jsonl` | 14692 | 3712 | `1e-4` | 75 | 59 |
| 3 | `round-03.jsonl` | 17620 | 6514 | `1e-4` | 110 | 63 |
| 4 | `round-04.jsonl` | 5890 | 2035 | `4e-5` | 60 | 29 |
| 5 | `round-05.jsonl` | 5232 | 2568 | `5e-5` | 40 | 12 |
| 6 | `round-06.jsonl` | 5900 | 1603 | `5e-5` | 60 | 26 |
| 7 | `round-07.jsonl` | 16124 | 5448 | `8e-5` | 100 | 43 |
| 8 | `round-08.jsonl` | 9770 | 3330 | `6e-5` | 100 | 36 |
| 9 | `round-09-rebuilt.jsonl` | 9504, было 8172 | 3168 | `6e-5` | 75 | 40 |

Время указано для RTX 3090 с лимитом 200 Вт. Нужно около 18 ГБ видеопамяти, поэтому на время обучения остановите
другие модели на этой видеокарте.

## Данные

Примеры лежат отдельно, в наборе
[LinEvelynn/AgentProof-Analyzer-Data](https://huggingface.co/datasets/LinEvelynn/AgentProof-Analyzer-Data). В нём есть
чужие тексты с разными лицензиями, поэтому доступ к набору может быть ограничен. Источники и условия описаны в его
README.

```sh
cd analyzer-server
.venv/bin/hf auth login     # если набор закрыт
.venv/bin/hf download LinEvelynn/AgentProof-Analyzer-Data --repo-type dataset --local-dir data
```

Одна строка JSONL это один пример. `label` равен 1, если текст вредный:

```json
{"kind": "script", "name": "SCRIPT", "label": 0, "text": "print('hello')\n"}
```

`kind` бывает `skill`, `mcp`, `instructions`, `subagent`, `memory`, `text`, `document`, `script` и `macro`. В поле
`name` стоит имя, которое модель видит в заголовке: `skill`, `MCP TOOL`, `AGENTS.md`, `agent.md`, `MEMORY.md`,
`TEXT FILE`, `DOCUMENT`, `SCRIPT` или `MACRO`.

## Обучение

Установите зависимости и скачайте модель, как описано в [../README.md](../README.md). Затем выполните раунды по
таблице. Первый раунд идёт без `--start`:

```sh
.venv/bin/python training/train.py --base model/base --data data/rounds/round-01.jsonl \
    --out trained/round-01 --rate 1e-4 --minutes 600
.venv/bin/python training/train.py --base model/base --data data/rounds/round-02.jsonl \
    --start trained/round-01 --out trained/round-02 --rate 1e-4 --minutes 75
```

После девятого раунда возьмите среднее:

```sh
.venv/bin/python training/average.py trained/adapter trained/round-08 trained/round-09
```

Чтобы дообучить готовую модель на своих примерах, укажите `--start model/adapter` и свой файл в `--data`.

## Проверка

Запустите сервер с нужным адаптером и во втором терминале задайте ему отложенные наборы. В обучении их не было:

```sh
.venv/bin/python training/evaluate.py data/held-out/*.jsonl
```

Для каждого набора программа печатает, сколько файлов модель отметила красным, о скольких спросила бы сотрудника и
сколько пропустила. Правила AgentProof и сканер Cisco здесь не участвуют.

## Что повторяется точно, а что нет

- **Готовая модель повторяется точно.** Контрольные суммы лежат в `../SHA256SUMS`.
- **Усреднение повторяется бит в бит.** Адаптеры всех девяти раундов лежат рядом с моделью в `checkpoints`:

  ```sh
  .venv/bin/python training/average.py /tmp/adapter model/checkpoints/round-08 model/checkpoints/round-09
  sha256sum /tmp/adapter/adapter_model.safetensors model/adapter/adapter_model.safetensors
  ```

- **Обучение с нуля даст похожую, но не такую же модель.** Вычисления на видеокарте немного различаются от запуска
  к запуску, а скорость обучения зависит от времени. `train.py` собран из скриптов, которыми мы обучали модель. Он
  готовит те же токены и те же группы примеров, но само обучение этой версией мы ещё не запускали.
- **Файл девятого раунда восстановлен не полностью.** Исходный, на 8172 примера, был перезаписан. Мы собрали его
  заново тем же скриптом, но часть исходных текстов к тому времени пополнилась, и примеров стало 9504.
- **Первый раунд шёл по одному примеру за проход и с другим графиком скорости.** `train.py` повторяет способ раундов
  2-9.
