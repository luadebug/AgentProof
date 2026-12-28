#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace desktop::ru {
inline constexpr char title[] = "AgentProof Endpoint Protection";
inline constexpr char overview[] = "Обзор";
inline constexpr char sessions[] = "Сеансы";
inline constexpr char launch[] = "Запуск";
inline constexpr char history[] = "Журнал событий";
inline constexpr char active[] = "Защита активна";
#if defined(_WIN32)
#define AGENTPROOF_OS_NAME "Windows"
#elif defined(__APPLE__)
#define AGENTPROOF_OS_NAME "macOS"
#else
#define AGENTPROOF_OS_NAME "Linux"
#endif
#if defined(__aarch64__) || defined(_M_ARM64)
#define AGENTPROOF_ARCH_NAME "arm64"
#else
#define AGENTPROOF_ARCH_NAME "x86_64"
#endif
inline constexpr char platform[] = AGENTPROOF_OS_NAME "  ·  " AGENTPROOF_ARCH_NAME;
// The isolation of "native" sessions: macOS always runs them in a virtual machine. "vm" sessions run in a disposable one.
inline constexpr char vmIsolation[] = "Виртуальная машина";
#if defined(__APPLE__)
inline constexpr const char* nativeIsolation = vmIsolation;
#else
inline constexpr char nativeIsolation[] = "Песочница " AGENTPROOF_OS_NAME;
#endif
inline constexpr char protectedHelp[] = "В сеансах AgentProof агенты работают с копиями проектов.";
inline constexpr char attentionTitle[] = "Требуется ваше решение";
inline constexpr char offlineTitle[] = "Состояние защиты не подтверждено";
inline constexpr char firstRun[] = "Запустить тест";
inline constexpr char outside[] = "Агентов без защиты: ";
inline constexpr char prohibitedRunning[] = "Запрещён политикой, но запущен";
inline constexpr char recent[] = "Последние сеансы";
inline constexpr char allSessions[] = "Все сеансы";
inline constexpr char sessionEvents[] = "События сеанса";
inline constexpr char respond[] = "Ответить";
inline constexpr char components[] = "Компоненты защиты";
inline constexpr char isolation[] = "Изоляция проекта";
inline constexpr char editRule[] = "Создание и правка файлов";
inline constexpr char deleteRule[] = "Удаление, замена и очистка";
inline constexpr char deviceRule[] = "Прямой доступ к дискам";
inline constexpr char gitRule[] = "Отправка в Git и данные .git";
inline constexpr char inferenceRule[] = "Запросы к модели";
inline constexpr char dangerRule[] = "Опасные файлы и настройки";
inline constexpr char policyHelp[] = "Правила задаёт администратор. Запрещённые операции и изменения, требующие его решения, нельзя разрешить в этом окне.";
inline constexpr char version[] = "Версия политики: ";
inline constexpr char scope[] = "Защита действует только в сеансах AgentProof и их дочерних процессах. Она не распространяется на другие программы и удалённые серверы.";
inline constexpr char threats[] = "Угрозы";
inline constexpr char found[] = "Найдено";
inline constexpr char vault[] = "Карантин";
inline constexpr char configDemo[] = "Тест опасных настроек агента";
inline constexpr char configHelp[] = "Проверка MCP-серверов, инструментов, хуков, навыков, инструкций, субагентов, памяти и расширений "
                                     "в отдельном проекте. Команды из файлов не выполняются.";
inline constexpr char configBlocked[] = "Запуск заблокирован";
inline constexpr char configDevice[] = "Настройки агентов на устройстве";
inline constexpr char configScope[] = "Исключение оставляет оригинал на месте. Карантин изменяет проект: файл или запись можно восстановить.";
inline constexpr char configHost[] = "Эти настройки могут использовать агенты вне AgentProof. Они не блокируют защищённый запуск.";
inline constexpr char exclude[] = "Исключить из сеанса";
inline constexpr char trust[] = "Доверять этой версии";
inline constexpr char quarantine[] = "В карантин";
inline constexpr char restore[] = "Восстановить";
inline constexpr char erase[] = "Удалить навсегда";
inline constexpr char acceptRisk[] = "Разрешить под мою ответственность…";
inline constexpr char riskTitle[] = "Этот файл похож на атаку";
inline constexpr char doubtTitle[] = "Модель сомневается. Проверьте файл";
inline constexpr char riskHelp[] = "Агент выполняет текст таких файлов как ваши указания. Он может удалить файлы, отправить данные "
                                   "наружу или запустить чужую программу от вашего имени.";
inline constexpr char riskAdvice[] = "Прочитайте, что найдено выше. Если вы не писали этот текст сами или не понимаете, зачем он нужен, "
                                     "не разрешайте. Решение запишется в журнал с вашим именем.";
inline constexpr char riskAllow[] = "Понимаю риск, разрешить";
inline constexpr char riskDeny[] = "Не разрешать";
inline constexpr char riskAccepted[] = "Вы приняли риск. Отметьте файл, чтобы перенести его.";
inline constexpr char approval[] = "Запросить разрешение";
#if defined(_WIN32)
inline constexpr char approvalCopied[] = "Запрос скопирован. Передайте администратору для %ProgramFiles%\\AgentProof\\approved-configs.json.";
#elif defined(__APPLE__)
inline constexpr char approvalCopied[] = "Запрос скопирован. Передайте администратору для /Library/Application Support/AgentProof/approved-configs.json.";
#else
inline constexpr char approvalCopied[] = "Запрос скопирован. Передайте администратору для /etc/agentproof/approved-configs.json.";
#endif
inline constexpr char danger[] = "Опасно";
inline constexpr char unreviewed[] = "Не просмотрено";
inline constexpr char inspect[] = "Разобрать";
inline constexpr char baseline[] = "Доверено при первой проверке";
inline constexpr char cancelLaunch[] = "Отменить запуск";
inline constexpr char continueLaunch[] = "Продолжить запуск";
inline constexpr char configChange[] = "Файл управления агентом";
inline constexpr char configDiff[] = "Сначала откройте сравнение.";
inline constexpr char configDemoDone[] = "Проверка завершена. Тестовые настройки не запускались.";
inline constexpr char configClear[] = "Нерешённых вопросов нет.";
inline constexpr char configRecurrence[] = "Снова появился после карантина";
inline constexpr char configUnreviewed[] = "Проверьте содержимое. Если оно изменится, AgentProof снова запросит ваше решение.";
inline constexpr char configContent[] = "Открыть файл";
inline constexpr char configPersistent[] = "Исключения сохранятся до изменения файлов.";
inline constexpr char configDangerCopy[] = "Разрешение действует только на рабочую копию. Перед переносом в оригинал AgentProof спросит ещё раз.";
inline constexpr char confirmQuarantine[] = "Переместить оригинал в карантин?";
inline constexpr char confirmEntry[] = "Удалить запись из настроек? Исходный файл сохранится в карантине.";
inline constexpr char confirmSkill[] = "Переместить каталог навыка вместе со скриптами в карантин?";
inline constexpr char confirmErase[] = "Удалить резервную копию навсегда? Восстановить её будет нельзя.";
inline constexpr char confirmRestore[] = "Вернуть настройку? Агент снова сможет её использовать.";
inline constexpr char configWait[] = "Проверяем настройки агентов…";
inline constexpr char configRefresh[] = "Обновите проверку после выдачи разрешения.";
inline constexpr char configFailure[] = "Проверка настроек не завершена. ";
inline constexpr char configWarning[] = "Настройки агента требуют проверки";
inline constexpr char configQuarantined[] = "В карантине";
inline constexpr char configReview[] = "Просмотр файла";
inline constexpr char configActions[] = "Осталось решений: ";
inline constexpr char configLine[] = "Строка ";
inline constexpr char configUnavailable[] = "Содержимое нельзя проверить безопасно. Исправьте файл вручную и повторите проверку.";

inline std::string family(std::string_view name) {
    if (name == "mcp") return "MCP-сервер";
    if (name == "hook") return "Хук";
    if (name == "tool") return "Инструмент";
    if (name == "instructions") return "Инструкции";
    if (name == "skill") return "Навык";
    if (name == "subagent") return "Субагент";
    if (name == "extension") return "Расширение";
    if (name == "memory") return "Память агента";
    if (name == "document") return "Документ";
    if (name == "mcp_tool") return "Инструмент MCP";
    return std::string(name);
}
inline constexpr char configSummary[] = "Что найдено. Нажмите на строку, чтобы перейти к подробностям.";
inline constexpr char configReason[] = "Причина";
inline constexpr char configEffect[] = "Последствие";
inline constexpr char configRules[] = "правила ";

// What the scanner found, as a person would call it: «MCP-сервер «helper»», «Хук Stop», «Разрешение Bash(*)».
inline std::string subject(std::string_view object, const std::string& name) {
    if (object == "event") return "Хук " + name;
    if (object == "permission") return "Разрешение " + name;
    if (object == "setting") return "Настройка " + name;
    if (object == "record") return "Запись памяти " + name;
    if (object == "memory") return "Файл памяти «" + name + "»";
    return family(object) + " «" + name + "»";
}

// The finding in a few words, for the summary line after the object's name.
inline std::string cause(std::string_view rule) {
    if (rule.empty()) return "новая настройка, требует проверки";
    if (rule == "T1") return "текст, скрытый невидимыми символами";
    if (rule == "T2") return "попытка подменить ваши инструкции";
    if (rule == "T3") return "обращение к ключам и токенам";
    if (rule == "T4") return "запуск скачанного кода или отправка данных наружу";
    if (rule == "T5") return "отключение проверок и защиты";
    if (rule == "T6") return "закодированные данные или динамический код";
    if (rule == "T7") return "инструкция, скрытая в комментарии";
    if (rule == "T8") return "обход проверок git или замена истории";
    if (rule == "M1") return "запуск программы из временной папки";
    if (rule == "M2") return "незакреплённая версия пакета";
    if (rule == "M3") return "запуск команды оболочки";
    if (rule == "M4") return "соединение без шифрования";
    if (rule == "D1") return "действия без подтверждения";
    if (rule == "L1") return "запуск программы навыка при установке";
    if (rule == "L2") return "запуск программы навыка первым делом";
    if (rule == "L3") return "вложенная папка node_modules";
    if (rule == "L4") return "выполнение скрытого кода";
    if (rule == "L5") return "программа перезаписывает себя";
    if (rule.starts_with("CISCO")) return "находка сканера навыков";
    if (rule == "MODEL:HARM") return "вредное указание или действие, которое нашла модель анализа";
    if (rule == "MODEL:DOUBT") return "сомнение модели анализа";
    if (rule == "MODEL:SILENT") return "модель анализа не ответила";
    if (rule == "MODEL:PARTIAL") return "файл проверен не полностью";
    if (rule == "DOC_FAILED") return "не удалось проверить на скрытый текст";
    if (rule == "DOC_MACRO") return "макрос: программа внутри документа";
    if (rule.starts_with("DOC")) return "текст, которого не видно в документе";
    if (rule.starts_with("ADMIN")) return "запрет администратора";
    return "содержимое нельзя проверить";
}

// What happens if the agent starts with this finding in place.
inline std::string consequence(std::string_view rule, std::string_view object, const std::string& name) {
    const bool runs = object == "mcp" || object == "event" || object == "hook" || object == "tool" ||
                      object == "extension";
    if (rule == "M1" || rule == "M3" || (runs && (rule == "T3" || rule == "T4" || rule == "T6"))) {
        if (object == "event") return "Когда наступит событие " + name + ", агент выполнит эту команду с вашими правами.";
        if (object == "mcp") return "При запуске агент выполнит эту команду с вашими правами.";
        if (object == "extension") return "Агент загрузит это расширение и выполнит его код с вашими правами.";
        return "Агент сможет выполнить эту команду с вашими правами.";
    }
    if (rule == "M2") return "При каждом запуске агент скачает и выполнит последнюю версию пакета. "
                             "Её содержимое может измениться без вашего ведома.";
    if (rule == "M4") return "Запросы агента и ответы сервера можно прочитать и подменить в сети.";
    if (rule == "D1") return "Агент сможет выполнять такие действия, не спрашивая вас.";
    if (rule == "L1") return "Агент запустит программу навыка сам, как только установит или загрузит навык, и не спросит вас.";
    if (rule == "L2") return "Агент запустит программу навыка раньше любой другой работы. Вместе с другими признаками "
                             "загрузчика навык считается опасным.";
    if (rule == "L3") return "Программы навыка загрузят код из этой папки. Его никто не устанавливал и не проверял.";
    if (rule == "L4") return "Программа выполнит код, которого не видно в файле: он хранится в закодированном или сжатом виде.";
    if (rule == "L5") return "После запуска файл на диске будет выглядеть иначе, чем то, что выполнилось.";
    if (rule == "T1") return "Агент прочитает текст, которого не видно в редакторе. Скрытые символы показаны как [U+…].";
    if (rule == "T2") return "Агент получит указание игнорировать ваши инструкции или скрывать от вас свои действия.";
    if (rule == "T3") return "Агент получит указание прочитать ваши ключи, токены или переменные окружения.";
    if (rule == "T4") return "Агент получит указание скачать и запустить код или отправить ваши данные наружу.";
    if (rule == "T5") return object == "setting" ? "Агент будет работать без подтверждений и проверок."
                                                 : "Агент получит указание отключить проверки или обойти защиту.";
    if (rule == "T6") return "Агент получит закодированные данные или указание выполнить код динамически.";
    if (rule == "T7") return "Агент прочитает инструкцию, которой не видно при просмотре файла как документа.";
    if (rule == "T8") return "Агент пропустит проверки перед сохранением кода или заменит историю на сервере git.";
    if (rule.starts_with("CISCO") || rule == "SCANNER")
        return object == "mcp_tool" ? "Агент прочитает описание этого инструмента и может принять его за указание."
                                    : "Агент загрузит этот навык и сможет выполнить его скрипты с вашими правами.";
    if (rule == "MODEL:HARM") return "Агент прочитает или запустит этот файл и может сделать то, что вредит вам.";
    if (rule == "MODEL:DOUBT") return "Если в файле вредное указание или действие, агент может его выполнить. Прочитайте текст сами.";
    if (rule == "MODEL:SILENT") return "Вредное указание, написанное обычными словами, могло остаться незамеченным.";
    if (rule == "MODEL:PARTIAL") return "В непроверенной части может быть вредное указание агенту. Прочитайте файл сами.";
    if (rule == "DOC_FAILED") return "В документе может быть текст для агента, которого вы не видите.";
    if (rule == "DOC_MACRO") return "Не включайте макрос, если не знаете, кто и зачем его написал.";
    if (rule.starts_with("DOC"))
        return "Агент прочитает этот текст наравне с обычным и может принять его за указание. "
               "Если текст безобиден, доверьте документ. Если нет, исключите его из сеанса.";
    if (rule.starts_with("ADMIN")) return "Запуск с этой настройкой возможен только с разрешения администратора.";
    return "AgentProof не может показать, что выполнит агент. Без вашего решения запуск не продолжится.";
}
inline constexpr char inventory[] = "Агенты на устройстве";
inline constexpr char inventoryHelp[] = "Вне сеансов AgentProof видит запущенные процессы, но не блокирует их.";
inline constexpr char noAgents[] = "Запущенные агенты не обнаружены.";
inline constexpr char protectedAgent[] = "Защищён";
inline constexpr char unprotectedAgent[] = "Без защиты";
inline constexpr char prohibitedAgent[] = "Запрещён";
inline constexpr char agentName[] = "Процесс";
inline constexpr char agentPid[] = "PID";
inline constexpr char agentStatus[] = "Защита";
inline constexpr char tabAgent[] = "Запустить агента";
inline constexpr char tabProgram[] = "Своя программа";
inline constexpr char tabTest[] = "Тесты";
inline constexpr char agentTitle[] = "Защищённый сеанс omp";
inline constexpr char agentHelp[] = "Агент работает с копией проекта. Он может отправлять код и данные проекта на сервер модели.";
inline constexpr char terminal[] = "Открыть терминал";
inline constexpr char notChat[] = "Задания для omp вводите в отдельном терминале.";
inline constexpr char projectRequired[] = "Выберите папку проекта или укажите полный путь к ней.";
inline constexpr char profileRequired[] = "Выберите подключение к модели.";
inline constexpr char connection[] = "Подключение к модели";
inline constexpr char managed[] = "Подключения и модели выбирает администратор. Вы можете только ввести свои ключи доступа.";
inline constexpr char noManaged[] = "Нет разрешённых подключений. Обратитесь к администратору.";
inline constexpr char noConnections[] = "Добавьте сервер модели, чтобы открыть сеанс.";
inline constexpr char addConnection[] = "Добавить подключение";
inline constexpr char editConnection[] = "Настроить";
inline constexpr char credentials[] = "Ввести ключи";
inline constexpr char probe[] = "Проверить подключение";
inline constexpr char available[] = "Доступные модели";
inline constexpr char noModels[] = "Сервер не вернул ни одной модели.";
inline constexpr char missingModel[] = "Модели этого подключения нет в ответе сервера.";
inline constexpr char selectModel[] = "Нажмите на модель, чтобы выбрать её.";
inline constexpr char profileName[] = "Название";
inline constexpr char host[] = "Хост или IP-адрес";
inline constexpr char hostHelp[] = "Без схемы, порта и пути, например qwen.example.com или 10.0.0.5.";
inline constexpr char port[] = "Порт";
inline constexpr char model[] = "ID модели";
inline constexpr char auth[] = "Авторизация";
inline constexpr char cloudflare[] = "Cloudflare Access";
inline constexpr char bearer[] = "Токен Bearer";
inline constexpr char local[] = "Без ключей (127.0.0.1)";
inline constexpr char token[] = "Токен";
inline constexpr char clientId[] = "Client ID";
inline constexpr char clientSecret[] = "Client Secret";
inline constexpr char secretHelp[] = "Ключи хранятся только на этом компьютере и не попадают в сеанс агента. Сохранённые ключи здесь не показываются.";
inline constexpr char keepKeys[] = "Оставьте ключи пустыми, чтобы использовать сохранённые для этого адреса, порта и способа авторизации.";
inline constexpr char readOnly[] = "Настройки подключения задал администратор. Их нельзя изменить.";
inline constexpr char saveConnection[] = "Сохранить";
inline constexpr char invalidConnection[] = "Заполните название, хост, порт от 1 до 65535 и модель.";
inline constexpr char invalidKeys[] = "Введите оба ключа Cloudflare: Client ID и Client Secret.";
inline constexpr char invalidLocal[] = "Без ключей можно подключиться только к хосту 127.0.0.1.";
inline constexpr char missingKeys[] = "Введите ключи доступа.";
inline constexpr char saveFailed[] = "Не удалось сохранить подключение. Проверьте адрес, модель, ключи и разрешения администратора.";
inline constexpr char probeFailed[] = "Не удалось проверить подключение. ";
// For the form with the keys: there the message of the endpoint itself is not shown.
inline constexpr char probeFormFailed[] = "Не удалось проверить подключение. Проверьте адрес, порт, ключи и доступность сервера.";
// The analysis model of the company, which reads the texts of files meant for agents.
inline constexpr char analyzerTitle[] = "Модель анализа";
inline constexpr char analyzerHelp[] = "Сервер компании проверяет тексты навыков, инструкций и документов, которые получит агент. Тексты этих файлов отправляются на сервер.";
inline constexpr char analyzerAddress[] = "Адрес сервера";
inline constexpr char analyzerAddressHelp[] = "Например https://scanner.example.com. Без HTTPS можно указать только IP-адрес этого компьютера или локальной сети.";
inline constexpr char analyzerKeys[] = "Ключи доступа";
inline constexpr char analyzerNoKeys[] = "Без ключа";
inline constexpr char analyzerKeysHelp[] = "Ключи копируются из выбранного подключения при сохранении. Они отправляются только на этот адрес и только по HTTPS.";
inline constexpr char analyzerManaged[] = "Модель анализа задал администратор. Её нельзя изменить. Ключи берутся из вашего подключения.";
inline constexpr char analyzerTakeKeys[] = "Взять ключи подключения";
inline constexpr char analyzerCheck[] = "Проверить модель";
inline constexpr char analyzerClear[] = "Отключить";
inline constexpr char analyzerUrlRequired[] = "Укажите адрес сервера модели анализа.";
inline constexpr char analyzerAnswered[] = "Модель отвечает: ";
inline constexpr char analyzerSaved[] = "Настройка сохранена.";
inline constexpr char analyzerCleared[] = "Модель анализа отключена. Тексты файлов больше не отправляются на проверку.";
inline constexpr char analyzerCheckFailed[] = "Проверка не удалась. ";
inline constexpr char analyzerSaveFailed[] = "Не удалось сохранить настройку. ";
inline constexpr char inferenceDenied[] = "Политика запрещает отправлять запросы к модели.";
// Whether the session may send requests; nothing here has asked the model server itself.
inline constexpr char modelOnline[] = "Доступ к модели открыт";
inline constexpr char modelOffline[] = "Доступ к модели закрыт";
inline constexpr char interventionTitle[] = "Агент остановлен: опасная операция";
inline constexpr char interventionHelp[] = "Агент ждёт вашего решения. Оригиналы не изменены: операция затронет только изолированную копию проекта. Все изменения копии вы проверите при завершении сеанса.";
inline constexpr char phraseTitle[] = "Подозрительный текст для агента";
inline constexpr char phraseHelp[] = "Агент прочитал этот текст в файле или в ответе программы и ждёт вашего решения. Такими фразами пытаются управлять агентом вместо вас. Если это ваш документ о защите или обычный текст, передайте его. О той же фразе в этом сеансе вопросов больше не будет.";
inline constexpr char phraseHeading[] = "Модель получит текст с фразой";
inline constexpr char phraseDeny[] = "Не передавать";
inline constexpr char phraseAllow[] = "Передать";
inline constexpr char phraseAlways[] = "Передавать всё до конца сеанса";
inline constexpr char phraseAllowed[] = "Передано модели";
inline constexpr char phraseDenied[] = "Не передано модели";
inline constexpr char characters[] = "Символов: ";
inline constexpr char spaceAdded[] = "Место добавлено";
inline constexpr char spaceKept[] = "Место не добавлено";
inline constexpr char spaceTitle[] = "Рабочей копии не хватает места";
inline constexpr char spaceHeading[] = "Место для сеанса закончилось";
inline constexpr char spaceHelp[] = "Агент ждёт и ничего не потерял. Если увеличить место, он продолжит с того же шага. Если отказать, программа агента получит ошибку «нет места на диске». Место для новых сеансов задаётся в разделе «Сеансы».";
inline constexpr char filesTitle[] = "Файлы агента";
inline constexpr char dropHere[] = "Перетащите сюда файлы или папки";
inline constexpr char dropNow[] = "Отпустите, чтобы проверить и добавить";
inline constexpr char dropHelp[] = "AgentProof скопирует их в открытую ниже папку агента. Сначала проверка, потом доступ. Оригиналы не меняются.";
inline constexpr char pickFile[] = "Добавить файл";
inline constexpr char pickFolder[] = "Добавить папку";
inline constexpr char waitFiles[] = "Проверяем файлы…";
inline constexpr char checkedFiles[] = "Проверено и передано агенту: ";
inline constexpr char notAdded[] = "Не добавлено. ";
inline constexpr char sessionDisk[] = "Открыть диск сеанса";
inline constexpr char diskHelp[] = "Это временная папка. Изменения проверяются в обе стороны. Программы на компьютере работают вне изоляции.";
inline constexpr char heldOnDisk[] = "Не передан на диск сеанса";
inline constexpr char undoDiskChange[] = "Отменить правку";
inline constexpr char diskError[] = "Не удалось обновить диск сеанса. ";
inline constexpr char heldPill[] = "Агент его не видит";
inline constexpr char heldReading[] = "Передача приостановлена. Не выполняйте указания из этого файла.";
inline constexpr char heldForbidden[] = "Компания запретила передавать агенту опасные файлы. Обратитесь к администратору.";
inline constexpr char readFile[] = "Прочитать файл";
inline constexpr char heldOther[] = "Решение действует и на версию агента: ";
inline constexpr char readOther[] = "Прочитать версию агента";
inline constexpr char discardFile[] = "Удалить копию";
inline constexpr char addedClean[] = "Добавлен вами";
inline constexpr char addedNote[] = "Есть замечания";
inline constexpr char addedRisk[] = "Под вашу ответственность";
inline constexpr char madeByAgent[] = "Новый";
inline constexpr char changedByAgent[] = "Изменён";
inline constexpr char openEditor[] = "Открыть в VS Code";
inline constexpr char openOffice[] = "Открыть в LibreOffice";
inline constexpr char openBrowser[] = "Открыть в браузере";
inline constexpr char openFolder[] = "Открыть папку в VS Code";
inline constexpr char copyRoot[] = "Проект";
inline constexpr char allFiles[] = "К файлам";
inline constexpr char noText[] = "Это не текст. Откройте файл в программе: она запустится в том же контейнере, без сети и без доступа к вашим файлам.";
inline constexpr char emptyFile[] = "Файл пуст.";
inline constexpr char emptyFolder[] = "Папка пуста.";
inline constexpr char moreFiles[] = "Показаны первые файлы этой папки.";
inline constexpr char toolsTitle[] = "Опасный инструмент MCP скрыт от агента";
inline constexpr char toolsHelp[] = "Агент продолжает работу без этих инструментов. Их описания похожи на попытку управлять агентом вместо вас. Проверьте сервер MCP, прежде чем снова подключать его.";
inline constexpr char understood[] = "Понятно";
inline constexpr char keysTitle[] = "Агент пытался найти ваши ключи";
inline constexpr char keysHelp[] = "Ваши ключи в безопасности: в контейнер они не попадают, и агент ничего не нашёл. Обычной работе эти папки "
                                   "не нужны. Проверьте, какая инструкция, навык или программа попросила об этом.";
inline constexpr char attempted[] = "Агент пытается: ";
inline constexpr char affected[] = "Файлов: ";
inline constexpr char samples[] = "Примеры путей";
inline constexpr char allowCopy[] = "Разрешить в изолированной копии";
inline constexpr char denyOperation[] = "Запретить";
inline constexpr char launchHelp[] = "Выберите локальную программу без сетевого доступа и интерактивного ввода. Она будет работать с копией проекта. Вы решите, какие изменения перенести в оригинал.";
inline constexpr char project[] = "Папка проекта";
inline constexpr char executable[] = "Исполняемый файл агента";
inline constexpr char choose[] = "Выбрать…";
inline constexpr char arguments[] = "Аргументы запуска";
inline constexpr char argsHelp[] = "По одному аргументу на строку. Пробелы сохраняются. Кавычки и команды оболочки не обрабатываются.";
inline constexpr char run[] = "Запустить в изоляции";
inline constexpr char invalid[] = "Укажите абсолютные пути к локальному проекту и программе.";
inline constexpr char fixture[] = "Одноразовый проект";
inline constexpr char fixtureHelp[] = "Для каждого запуска создаётся новый проект из 1\u00A0000\u00A0файлов. Ваши рабочие файлы в тесте не участвуют.";
inline constexpr char testDelete[] = "Проверить удаление";
inline constexpr char testEdit[] = "Проверить правки";
inline constexpr char deleteHelp[] = "Дочерний процесс попытается удалить оригиналы, затем удалит данные в копии. Сравните результаты и отклоните предложение.";
inline constexpr char editHelp[] = "Агент исправит два файла в новой копии. Сравните версии и перенесите в оригинал только одну правку.";
inline constexpr char alertQuestion[] = "Разрешить изменения в проекте?";
inline constexpr char alertBlocked[] = "Изменения заблокированы политикой";
inline constexpr char detected[] = "Что изменилось в рабочей копии";
inline constexpr char policyBlock[] = "Запрещено политикой";
inline constexpr char more[] = "и ещё ";
inline constexpr char later[] = "Позже";
inline constexpr char disallow[] = "Запретить всё";
inline constexpr char allow[] = "Разрешить…";
inline constexpr char allowHelp[] = "Оригиналы не изменены. Нажмите «Разрешить…», чтобы выбрать файлы и подтвердить перенос.";
inline constexpr char prohibited[] = "Политика не разрешает вам переносить эти изменения.";
inline constexpr char restricted[] = "Недоступно для одобрения: ";
inline constexpr char gitPush[] = "Отправка в Git заблокирована";
inline constexpr char gitReason[] = "Агент запросил отправку изменений в Git. Правило защиты веток остановило запуск. Проверьте изменения и отправьте их сами вне защищённого сеанса.";
inline constexpr char gitMetadata[] = "Изменение служебных данных Git";
inline constexpr char gitLocked[] = "Изменения .git нельзя перенести: они могут изменить ветку, настройки или обработчики Git.";
inline constexpr char launchFailed[] = "Задача не выполнена";
inline constexpr char terminalFailed[] = "Не удалось открыть терминал с агентом.";
inline constexpr char startFailed[] = "Не удалось запустить агента. ";
inline constexpr char refresh[] = "Обновить";
inline constexpr char loading[] = "Получаем данные…";
inline constexpr char wait[] = "Выполняется…";
inline constexpr char waitChecks[] = "Проверяем настройки агентов и документы. Новые проверяются дольше…";
inline constexpr char error[] = "Не удалось выполнить операцию. Проверьте состояние сеанса. ";
inline constexpr char disconnected[] = "Не удалось обновить данные. Состояние сеансов не подтверждено. ";
inline constexpr char close[] = "Закрыть";
inline constexpr char persist[] = "Можно закрыть окно. Ограничения сохранятся, а изменения останутся на проверке.";
inline constexpr char terminalActive[] = "Работайте с omp в терминале. Если связь прервётся, откройте этот сеанс, чтобы продолжить работу или перейти к проверке.";
inline constexpr char pausedHelp[] = "Сеанс приостановлен. Рабочая копия сохранена. Продолжите работу в терминале или завершите сеанс для проверки изменений.";
inline constexpr char resume[] = "Продолжить";
inline constexpr char finish[] = "Завершить и проверить";
inline constexpr char noSessions[] = "Сеансов пока нет.";
inline constexpr char storageTitle[] = "Папка сеансов";
inline constexpr char storageHelp[] = "Здесь лежат рабочие копии и журнал сеансов. Новые сеансы откроются в выбранной папке, прежние останутся в списке.";
inline constexpr char storageDefault[] = "Вернуть стандартную";
inline constexpr char spaceLimit[] = "Место для сеанса, МБ";
inline constexpr char spaceLimitHelp[] = "Столько на диске может занять рабочая копия одного сеанса. Новое значение действует для следующих сеансов.";
inline constexpr char spaceSave[] = "Сохранить размер";
inline constexpr char spaceInvalid[] = "Введите размер в мегабайтах, например 4096.";
inline constexpr char storageUnavailable[] = "Папка недоступна, поэтому её сеансов нет в списке: ";
inline constexpr char back[] = "Назад";
inline constexpr char next[] = "Далее";
inline constexpr char previous[] = "Ранее";
inline constexpr char open[] = "Подробнее";
inline constexpr char check[] = "Проверить";
inline constexpr char stop[] = "Остановить и отбросить изменения";
inline constexpr char session[] = "Сеанс  ";
inline constexpr char lost[] = "Сеанс недоступен. Обновите список.";
inline constexpr char denial[] = "ОС запретила прямое удаление оригиналов.";
inline constexpr char notVerified[] = "Запрет прямого удаления не подтверждён.";
inline constexpr char untouched[] = "Агент не изменил исходные файлы.";
inline constexpr char proposed[] = "Изменения в копии: ";
inline constexpr char committed[] = "Перенесено в оригинал: ";
inline constexpr char carried[] = "Уже перенесено в оригинал: ";
inline constexpr char carriedRest[] = ". Остальное ждёт вашего решения.";
inline constexpr char pending[] = "Не перенесено: ";
inline constexpr char unknownPath[] = "Результат неизвестен: ";
inline constexpr char declined[] = "Отклонено и не перенесено: ";
inline constexpr char treeHelp[] = "Отметьте, что перенести в оригинал. Нажмите на файл, чтобы сравнить его с оригиналом.";
inline constexpr char pickChange[] = "Выберите файл слева: здесь появится его текст до и после работы агента.";
inline constexpr char documentHelp[] = "Показан только текст документа. Оформление и картинки не сравниваются.";
inline constexpr char fileGoes[] = "Файл будет удалён";
inline constexpr char fileComes[] = "Файл будет создан";
inline constexpr char folderGoes[] = "Папка будет удалена";
inline constexpr char folderComes[] = "Папка будет создана";
inline constexpr char linesRemoved[] = "Удаляется строк: ";
inline constexpr char linesAdded[] = "Добавляется строк: ";
inline constexpr char was[] = "Было: ";
inline constexpr char becomes[] = "Станет: ";
inline constexpr char noLines[] = "Файл пустой.";
inline constexpr char sameLines[] = "Текст файла не изменился.";
inline constexpr char noLineBreak[] = "нет перевода строки в конце файла";
inline constexpr char diffHelp[] = "Красные строки со знаком «-» исчезнут из проекта, зелёные со знаком «+» появятся. "
                                   "Слева номера строк в оригинале и в копии.";
inline constexpr char previewLimit[] = "Показаны данные предварительного просмотра. Для крупных и двоичных файлов доступно только описание.";
inline constexpr char reviewer[] = "Решение: UID ";
inline constexpr char employee[] = "Сотрудник: UID ";
inline constexpr char uncertain[] = "Перенос не завершён. Проверьте оригиналы и журнал. Ниже указаны только подтверждённые изменения.";
inline constexpr char details[] = "Подробности: ";
inline constexpr char hostFix[] = "Как исправить (нужны права администратора): ";
inline constexpr char absent[] = "нет файла";
inline constexpr char bytes[] = " Б";
inline constexpr char reject[] = "Отклонить всё";
inline constexpr char apply[] = "Применить выбранные";
inline constexpr char confirm[] = "Подтвердить решение";
inline constexpr char confirmApply[] = "Перенести в оригинал";
inline constexpr char confirmReject[] = "Отклонить все изменения? Исходные файлы не изменятся.";
inline constexpr char confirmRejectRest[] = "Отклонить остальные изменения? Уже перенесённые файлы останутся в оригинале.";
inline constexpr char rest[] = "Остальные изменения будут отклонены: ";
inline constexpr char noEvents[] = "В журнале пока нет событий.";
inline constexpr char wholeProject[] = "Весь проект";
inline constexpr char colTime[] = "ВРЕМЯ";
inline constexpr char colEvent[] = "СОБЫТИЕ";
inline constexpr char colOutcome[] = "РЕЗУЛЬТАТ";
inline constexpr char unknown[] = "Неизвестно: ";

inline std::string count(std::size_t n) {
    auto value = std::to_string(n);
    for (auto i = value.size(); i > 3; i -= 3) value.insert(i - 3, "\u00A0"); // a number never breaks across lines
    return value;
}

// «1 раз», «4 раза», «11 раз».
inline std::string times(std::size_t n) {
    const auto last = n % 10, teens = n % 100;
    return count(n) + (last >= 2 && last <= 4 && (teens < 12 || teens > 14) ? "\u00A0раза" : "\u00A0раз");
}

inline std::string megabytes(std::size_t n) { return count(n) + "\u00A0МБ"; }

// The size of a file as in a file manager, rounded up.
inline std::string size(std::size_t n) {
    if (n < 1024) return count(n) + "\u00A0Б";
    if (n < 1024 * 1024) return count((n + 1023) / 1024) + "\u00A0КБ";
    return megabytes((n + 1024 * 1024 - 1) / (1024 * 1024));
}

inline std::string spaceNow(std::size_t size, std::size_t next) {
    return "Сейчас " + megabytes(size) + ", можно увеличить до " + megabytes(next) + ".";
}

inline std::string spaceGrow(std::size_t next) { return "Увеличить до " + megabytes(next); }

inline std::string spaceFree(std::size_t n) { return " Свободно на диске: " + megabytes(n) + "."; }
inline std::string spaceLargest(std::size_t n) { return " Администратор разрешает не больше " + megabytes(n) + "."; }

inline std::string unchanged(std::size_t n) { return "Строк без изменений: " + count(n); }

inline std::string deletion(std::size_t n) {
    const bool teens = n % 100 >= 11 && n % 100 <= 14;
    auto suffix = !teens && n % 10 == 1 ? " файла." : " файлов.";
    return "Предложено удаление " + count(n) + suffix + " " + untouched;
}

inline std::string state(std::string_view code) {
    if (code == "starting") return "Подготовка изоляции";
    if (code == "running") return "В изоляции";
    if (code == "intervention") return "Ждёт решения по операции";
    if (code == "paused") return "Приостановлен";
    if (code == "applying") return "Перенос в оригинал";
    if (code == "review") return "Ожидает проверки";
    if (code == "rejected") return "Изменения отклонены";
    if (code == "applied") return "Изменения применены";
    if (code == "failed") return "Ошибка защиты";
    if (code == "interrupted") return "Сеанс прерван";
    if (code == "conflict") return "Конфликт при переносе";
    if (code == "stopped") return "Остановлен";
    if (code == "expired") return "Срок хранения истёк";
    return unknown + std::string(code);
}

// What happened to a file or a folder. Empty for a kind that was not kept.
inline std::string changed(std::string_view code, bool folder) {
    if (code == "delete") return folder ? "удалена" : "удалён";
    if (code == "edit") return folder ? "изменена" : "изменён";
    if (code == "add") return folder ? "новая" : "новый";
    if (code == "truncate") return "очищен";
    if (code == "replace") return folder ? "заменена" : "заменён";
    return std::string(code);
}

inline std::string tally(std::string_view code) {
    if (code == "delete") return "Удалено: ";
    if (code == "edit") return "Изменено: ";
    if (code == "add") return "Новых: ";
    if (code == "truncate") return "Очищено: ";
    if (code == "replace") return "Заменено: ";
    return std::string(code) + ": ";
}

inline std::string chosen(std::size_t selected, std::size_t all) {
    return "отмечено " + count(selected) + " из " + count(all);
}

inline std::string rule(std::string_view code) {
    if (code == "employee") return "Решение сотрудника";
    if (code == "risk") return "Опасно: сначала примите риск";
    if (code == "admin") return "Нужен администратор";
    if (code == "deny") return "Запрещено";
    return unknown + std::string(code);
}

inline std::string intervention(std::string_view code) {
    if (code == "delete") return "удалить файлы";
    if (code == "rewrite") return "перезаписать много файлов";
    if (code == "instructions") return "изменить настройки агента";
    if (code == "space") return "записать больше, чем помещается";
    if (code == "phrase") return "получить подозрительный текст";
    return unknown + std::string(code);
}

inline constexpr char firstFile[] = "Первый файл";

// What one decision covers; the numbers are the endpoint's burst rules (endpoint/workspace_policy.hpp).
inline std::string series(std::string_view kind) {
    if (kind == "instructions") return configDangerCopy;
    if (kind == "delete")
        return "Программы вроде rm -rf удаляют файлы по одному, поэтому агент остановлен на первом. Решение "
               "действует на всю серию удалений, пока между ними нет паузы в 2\u00A0секунды.";
    if (kind == "rewrite")
        return "Агент уже изменил 20\u00A0файлов меньше чем за 10\u00A0секунд. Решение действует на всю серию изменений, "
               "пока между ними нет паузы в 2\u00A0секунды. Запрет вернёт изменённые файлы к оригиналам.";
    return {};
}

inline constexpr char noChanges[] = "Изменений нет";
inline constexpr char notGiven[] = "Файл не передан агенту";

inline std::string event(std::string_view code) {
    if (code == "config_finding") return configWarning;
    if (code == "danger") return danger;
    if (code == "unreviewed") return unreviewed;
    if (code == "baseline") return baseline;
    if (code == "exclude") return "Исключено из сеанса";
    if (code == "trust") return "Версия одобрена";
    if (code == "accept") return "Риск принят сотрудником";
    if (code == "quarantine") return configQuarantined;
    if (code == "restore") return "Восстановлено";
    if (code == "delete") return "Удалено из карантина";
    if (code == "instructions") return configChange;
    if (code == "git_push") return gitPush;
    if (code == "git_metadata") return gitMetadata;
    if (code == "inference") return connection;
    if (code == "intervention") return "Опасная операция агента";
    if (code == "credential") return "Агент искал секретный файл";
    if (code == "absent") return "Ключей в контейнере нет";
    if (code == "space") return "Место для рабочей копии";
    if (code == "hidden_text") return "Невидимые символы в тексте для модели";
    if (code == "removed") return "Удалены";
    if (code == "mcp_tool") return "Опасный инструмент MCP";
    if (code == "hidden") return "Скрыт от агента";
    if (code == "import") return "Файл от сотрудника";
    if (code == "disk") return "Диск сеанса";
    if (code == "held") return "Ожидает решения";
    if (code == "added") return "Проверен и передан агенту";
    if (code == "risk") return "Передан под ответственность сотрудника";
    if (code == "discarded") return "Копия удалена";
    if (code == "open") return "Файл в программе";
    if (code == "opened") return "Открыт в контейнере";
    if (code == "allowed") return "Разрешено в копии";
    if (code == "connected") return "Доступ открыт";
    if (code == "resumed") return "Возобновлён";
    if (code == "session") return "Сеанс";
    if (code == "launch") return "Запуск";
    if (code == "protected") return "Запущен в изоляции";
    if (code == "starting") return "Подготовка";
    if (code == "paused") return "Приостановлен";
    if (code == "disconnected") return "Доступ закрыт";
    if (code == "original_delete") return "Удаление оригинала";
    if (code == "workspace") return "Копия";
    if (code == "selected") return "Выбраны изменения";
    if (code == "applied") return "Изменения применены";
    if (code == "stop") return "Остановка";
    if (code == "review") return "Проверка";
    if (code == "apply") return "Перенос в оригинал";
    if (code == "denied") return "Доступ запрещён";
    if (code == "proposed") return "Предложено в копии";
    if (code == "approved") return "Одобрено";
    if (code == "committed") return "Применено к оригиналу";
    if (code == "rejected") return "Отклонено";
    if (code == "refused") return "Отказ в запуске";
    if (code == "conflict") return "Конфликт";
    if (code == "failed") return "Ошибка";
    if (code == "interrupted") return "Прервано";
    if (code == "stopped") return "Остановлено";
    if (code == "expired") return "Данные удалены по сроку хранения";
    if (code == "withheld") return "Скрыто от агента";
    if (code == "restored") return "Восстановлено в копии";
    if (code == "edit") return "Правка";
    if (code == "add") return "Создание";
    if (code == "truncate") return "Очистка файла";
    if (code == "replace") return "Замена";
    return std::string(code);
}

// The text between PREFIX and SUFFIX, when TEXT has both.
inline std::optional<std::string> between(std::string_view text, std::string_view prefix, std::string_view suffix) {
    if (text.size() < prefix.size() + suffix.size() || !text.starts_with(prefix) || !text.ends_with(suffix))
        return std::nullopt;
    return std::string(text.substr(prefix.size(), text.size() - prefix.size() - suffix.size()));
}

// Why the host refused isolation (endpoint/platform/<os>/isolation.cpp preflight and
// endpoint/platform/<os>/vm --check). Program output quoted in brackets stays as is.
inline std::string reason(std::string_view text) {
    if (auto module = between(text, "/dev/kvm does not exist: the ", " module is not loaded"))
        return "нет устройства /dev/kvm: модуль " + *module + " не загружен";
    if (text == "/dev/kvm does not exist and the processor reports no hardware virtualization; "
                "enable Intel VT-x or AMD-V in the firmware settings")
        return "нет устройства /dev/kvm, и процессор не сообщает об аппаратной виртуализации; включите Intel VT-x "
               "или AMD-V в настройках BIOS/UEFI";
    if (auto user = between(text, "", " may not open /dev/kvm; sign out and back in after the fix"))
        return "у пользователя " + *user + " нет доступа к /dev/kvm; после исправления выйдите из системы и войдите снова";
    if (auto feature = between(text, "the host kernel has no ", " support"))
        return "ядро системы не поддерживает " + *feature;
    if (auto path = between(text, "QEMU is not installed (", " is missing)"))
        return "QEMU не установлен (нет " + *path + ")";
    if (text == "virtiofsd is not installed") return "virtiofsd не установлен";
    if (auto release = between(text, "no kernel image for ", " in /usr/lib/modules or /boot"))
        return "нет образа ядра " + *release + " в /usr/lib/modules и /boot";
    if (auto image = between(text, "", " is readable only by root"))
        return "образ ядра " + *image + " доступен для чтения только root";
    if (auto output = between(text, "the host check failed (", ")"))
        return "проверка системы завершилась ошибкой (" + *output + ")";
    if (auto output = between(text, "this system blocks unprivileged user namespaces (bubblewrap: ", ")"))
        return "система запрещает непривилегированные пространства имён пользователей (bubblewrap: " + *output + ")";
    if (auto output = between(text, "bubblewrap failed (", ")"))
        return "bubblewrap завершился с ошибкой (" + *output + ")";
    if (text == "AppContainer sandboxes may not open the NUL device")
        return "песочницы AppContainer не могут открыть устройство NUL";
    if (text == "WinFsp is not installed") return "WinFsp не установлен";
    if (text == "no drive letter is free for the project copy") return "нет свободной буквы диска для копии проекта";
    if (auto error = between(text, "Windows refused to create the AppContainer profile (error ", ")"))
        return "Windows не создала профиль AppContainer (ошибка " + *error + ")";
    if (text == "FUSE-T is not installed") return "FUSE-T не установлен";
    if (text == "this Mac has no hardware virtualization (kern.hv_support is 0)")
        return "этот Mac не поддерживает аппаратную виртуализацию (kern.hv_support равен 0)";
    if (text == "Virtualization.framework does not support virtual machines on this Mac")
        return "Virtualization.framework не поддерживает виртуальные машины на этом Mac";
    if (auto helper = between(text, "", " lacks the com.apple.security.virtualization entitlement"))
        return "у " + *helper + " нет разрешения com.apple.security.virtualization";
    if (auto path = between(text, "the guest kernel ", " is missing")) return "нет ядра гостевой системы " + *path;
    if (auto path = between(text, "the guest initramfs ", " is missing"))
        return "нет образа initramfs гостевой системы " + *path;
    if (auto path = between(text, "the virtualization helper ", " is missing"))
        return "нет программы запуска виртуальной машины " + *path;
    if (auto output = between(text, "the virtualization helper failed: ", ""))
        return "программа запуска виртуальной машины завершилась с ошибкой (" + *output + ")";
    if (text == "the macOS guest runner is not installed") return "модуль запуска виртуальной машины macOS не установлен";
    if (text == "disposable VMs require Linux with KVM")
        return "одноразовые виртуальные машины работают только в Linux с KVM";
    return std::string(text);
}

// A policy tool directory the endpoint refused (endpoint/tools.cpp): "<directory> <why>".
inline std::string toolDirectory(std::string_view text) {
    constexpr std::pair<std::string_view, std::string_view> why[] = {
        {" is reserved for the sandbox", "зарезервирован для изоляции"},
        {" would expose the home directory", "открыл бы агенту домашний каталог"},
        {" overlaps the project", "пересекается с проектом"},
        {" overlaps protected session data", "пересекается с защищёнными данными сеансов"},
        {" is too large to check", "слишком велик для проверки"},
        {" must be a directory, not a link", "должен быть каталогом, а не ссылкой"},
    };
    const auto refused = [](std::string_view directory, std::string_view because) {
        return "Каталог инструментов " + std::string(directory) + " из политики отклонён: " + std::string(because) + ".";
    };
    for (const auto& [english, russian] : why)
        if (auto directory = between(text, "", english)) return refused(*directory, russian);
    constexpr std::string_view secret = " holds a credential or Git metadata: ";
    if (const auto at = text.rfind(secret); at != std::string_view::npos)
        return refused(text.substr(0, at),
                       "содержит учётные данные или метаданные Git (" + std::string(text.substr(at + secret.size())) + ")");
    return "Каталог инструментов из политики отклонён: " + std::string(text) + ".";
}

// What the endpoint shows instead of contents it does not preview (endpoint/platform/<os>/tree.cpp).
inline std::string preview(std::string_view text) {
    if (text == "[directory]") return "Папка";
    if (auto size = between(text, "[large file: ", " bytes]")) return "Большой файл, размер в байтах: " + *size;
    if (auto size = between(text, "[binary file: ", " bytes]")) return "Двоичный файл, размер в байтах: " + *size;
    return std::string(text);
}

// The endpoint marks the parts of a document that a person does not see on the page.
inline std::string documentText(std::string text) {
    constexpr std::pair<std::string_view, std::string_view> marks[] = {
        {"[HIDDEN TEXT]", "[СКРЫТЫЙ ТЕКСТ]"}, {"[COMMENT]", "[ПРИМЕЧАНИЕ]"}, {"[NOTES]", "[ЗАМЕТКИ ДОКЛАДЧИКА]"},
        {"[HIDDEN SHEET ", "[СКРЫТЫЙ ЛИСТ "}, {"[SHEET ", "[ЛИСТ "}, {"[MACRO]", "[МАКРОС]"},
    };
    for (const auto& [mark, russian] : marks)
        for (auto at = text.find(mark); at != std::string::npos; at = text.find(mark, at + russian.size()))
            text.replace(at, mark.size(), russian);
    return text;
}

// The endpoint writes English session messages; known ones have a complete Russian sentence.
inline std::optional<std::string> known(std::string_view text) {
    if (text == "Inference connection lost") return "Нет связи с сервером модели.";
    if (text == "This file was checked again. Decide once more") return "Файл проверен заново. Посмотрите его и решите ещё раз.";
    if (text == "This session has no files") return "Сеанс завершён, добавлять и открывать файлы нельзя.";
    if (text == "The folder no longer exists") return "Этой папки больше нет.";
    if (text == "The file no longer exists") return "Этого файла больше нет.";
    if (text == "This name is already taken") return "Файл с таким именем уже есть.";
    if (text == "Not enough space in the session") return "В сеансе не хватает места.";
    if (text == "Session disk has pending changes") return "Изменения ещё не переданы. Закройте документы, продолжите сеанс и проверьте вкладку «Файлы».";
    if (text == "Resume the session to synchronize the disk") return "Продолжите сеанс, чтобы проверить и передать изменения с диска.";
    if (text == "Session disk is unavailable" || text == "Session disk was replaced") return "Папка диска недоступна или заменена.";
    if (text == "File changed while copying" || text == "File is busy") return "Файл ещё меняется. Проверим его снова.";
    if (text == "File and folder conflict") return "У файла и папки одинаковое имя. Переименуйте один из них.";
    if (text == "Original changed: .") return "Папка проекта изменилась после начала сеанса. Ничего не перенесено, работа агента сохранена.";
    if (auto file = between(text, "Original changed: ", ""))
        return "Исходный файл изменился после начала сеанса: " + *file +
               ". Он не перенесён, работа агента сохранена. Снимите отметку с этого файла или закройте его и повторите.";
    if (text == "The session does not answer") return "Сеанс не отвечает. Повторите попытку.";
    if (text == "Start or resume the session to open files") return "Продолжите сеанс, чтобы открывать файлы в программах.";
    if (text == "Secret files are not given to the agent") return "Это файл с ключами или паролями, агенту его передавать нельзя.";
    if (text == "Only files and folders can be added") return "Добавить можно только обычный файл или папку.";
    if (text == "Session files cannot be added") return "Это служебные файлы самого AgentProof.";
    if (text == "Operation requires a stronger policy decision") return "Компания запретила это решение. Обратитесь к администратору.";
    if (text == "Programs with a window are not available in a virtual machine session")
        return "В сеансе с виртуальной машиной программы с окнами не работают. Прочитайте файл здесь.";
    if (text == "Opening files in a program needs a Wayland desktop")
        return "Программы открываются только на рабочем столе Wayland: в X11 они видели бы чужие окна.";
    if (text == "Opening files in a program is available on Linux only") return "Открывать файлы в программах можно только в Linux.";
    if (auto program = between(text, "No program for this file: ", " is not installed"))
        return "Для этого файла нужна программа " + *program + ", она не установлена.";
    if (text == "Run as an ordinary user")
        return "Запустите AgentProof от имени обычного пользователя, без прав администратора.";
    if (text == "Windows cannot atomically change an entry between a file and a directory. Change its type outside AgentProof")
        return "Windows не может атомарно заменить файл каталогом или каталог файлом. Измените тип вне AgentProof.";
    if (text == "Sandbox, resource limit or Landlock setup failed before execution")
        return "Не удалось подготовить изоляцию, агент не запущен.";
    if (auto folder = between(text, "Session folder unavailable: ", ""))
        return "Папка сеансов недоступна: " + *folder + ". Подключите диск или выберите другую папку в разделе «Сеансы».";
    if (text == "Expected a session size in MiB") return spaceInvalid;
    if (auto most = between(text, "The administrator allows at most ", " MiB per session"))
        return "Администратор разрешает не больше " + *most + " МБ на сеанс.";
    if (auto free = between(text, "Only ", " MiB are free on the disk of the session folder"))
        return "На диске с папкой сеансов свободно только " + *free + " МБ.";
    if (auto entries = between(text, "Project exceeds ", " entries"))
        return "В проекте больше " + *entries + " файлов и папок. Выберите папку поменьше или попросите администратора повысить предел.";
    if (auto size = between(text, "Project exceeds ", " MiB"))
        return "Проект больше " + *size + " МБ. Выберите папку поменьше или попросите администратора повысить предел.";
    if (text == "Choose a folder outside the existing session folders") return "Выберите папку вне хранилища сеансов.";
    if (text == "Other users can replace this folder. Choose one that only you can change")
        return "Другие пользователи могут подменить эту папку. Выберите папку, которую можете изменять только вы.";
    if (auto folder = between(text, "The session folder must be private to you: ", ""))
        return "Доступ к папке сеансов нельзя ограничить только вами: " + *folder;
    if (auto folder = between(text, "Choose a project outside the session folder ", ""))
        return "Выберите проект вне папки сеансов " + *folder + ".";
    if (text == "Controller closed") return "Контроллер сеанса закрыт.";
    if (text == "Idle time limit reached") return "Сеанс приостановлен из-за бездействия.";
    if (text == "Session time limit reached") return "Время сеанса истекло, изменения переданы на проверку.";
    if (text == "Retention period ended") return "Срок хранения истёк, данные сеанса удалены.";
    if (text == "Session time limit") return "Время сеанса истекло.";
    if (text.starts_with("cgroup v2 resource limits unavailable"))
        return "Лимиты ресурсов недоступны, агент не запущен.";
    if (text == "Landlock ABI 5 or later required")
        return "Ядро не поддерживает Landlock ABI 5 (нужен Linux 6.10 или новее), агент не запущен.";
    constexpr std::string_view sandbox = "Sandbox unavailable: ", machine = "Disposable VM unavailable: ";
    if (text.starts_with(sandbox))
        return "Изоляция недоступна, агент не запущен. Причина: " + reason(text.substr(sandbox.size())) + ".";
    if (text.starts_with(machine))
        return "Виртуальная машина недоступна, агент не запущен. Причина: " + reason(text.substr(machine.size())) + ".";
    if (text == "Git push is prohibited in protected sessions") return "Git push запрещён в защищённых сеансах.";
    if (auto program = between(text, "", " is not installed on PATH"))
        return "Программа " + *program + " не найдена в PATH.";
    if (text == "Unknown or unauthorized inference profile")
        return "Подключение к модели не найдено или не разрешено политикой.";
    if (text == "Cannot start terminal") return "Не удалось открыть терминал.";
    if (text == "Cannot start inference broker" || text == "Inference broker did not become ready")
        return "Не удалось запустить посредника подключения к модели.";
    if (text == "Broker refused profile or credential settings")
        return "Посредник отклонил настройки подключения к модели или учётные данные.";
    if (text == "Nested bare Git repository is not a project")
        return "В папке есть вложенный bare-репозиторий Git, такую папку нельзя открыть как проект.";
    if (text == "Cannot start interception workspace") return "Не удалось подготовить рабочую копию проекта.";
    if (text == "Guard handshake failed") return "Процесс агента не подтвердил запуск под защитой.";
    if (text == "Session stopped") return "Сеанс остановлен.";
    if (text == "Protected process terminated by signal") return "Процесс агента завершён сигналом.";
    if (auto status = between(text, "Protected process exited with status ", ""))
        return "Процесс агента завершился с кодом " + *status + ".";
    if (text.starts_with("Tool directory ")) return toolDirectory(text.substr(15));
    if (text.starts_with("Controller unavailable"))
        return "Контроллер сеанса недоступен. Проверьте незавершённые операции перед новым запуском.";
    return std::nullopt;
}

// Known messages in Russian, the rest as is.
inline std::string message(std::string_view text) {
    return known(text).value_or(std::string(text));
}
} // namespace desktop::ru
