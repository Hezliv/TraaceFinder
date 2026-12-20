package tracefinder.processing;

import tracefinder.model.*;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Частина «обробка»: рахує записи за рівнями, відмічає підозрілі (оцінка 3 і вище),
 * групує їх за IP та знаходить невідомі рівні.
 * Розбір рядків тут не робимо: це вже зробив LogParser, а некоректні рядки
 * просто передаємо далі у Findings.
 */
public class Analyzer {
    // Записи з оцінкою не меншою за це число вважаються підозрілими
    private static final int FLAG_THRESHOLD = 3;

    private final List<LogEntry> entries;      // коректні записи
    private final List<MalformedLine> malformed; // пошкоджені рядки (лише передаємо у звіт)
    private final Rulebook rulebook;           // правила: рівень -> оцінка

    public Analyzer(ParseResult result, Rulebook rulebook) {
        this.entries = result.entries();
        this.malformed = result.malformed();
        this.rulebook = rulebook;
    }

    /** Чи відмічений запис: рівень відомий у правилах і його оцінка >= порогу. */
    private boolean isFlagged(LogEntry entry) {
        // severityOf повертає Optional: порожній, якщо рівня немає в правилах.
        // Тоді map не виконується, і orElse(false) каже «не відмічений».
        return rulebook.severityOf(entry.level())
                .map(score -> score >= FLAG_THRESHOLD)
                .orElse(false);
    }

    /** Скільки записів на кожен рівень із правил (невідомі рівні сюди не входять). */
    private Map<String, Integer> getActivitySummary() {
        // Спочатку нулі для всіх рівнів із правил, щоб рівень без записів теж був у звіті
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (String level : rulebook.levels()) {
            counts.put(level, 0);
        }
        for (LogEntry entry : entries) {
            if (counts.containsKey(entry.level())) {
                // merge: додає 1 до поточного значення
                counts.merge(entry.level(), 1, Integer::sum);
            }
        }
        // Сортуємо від найчастішого рівня до найрідшого (сортування стабільне:
        // при рівній кількості лишається порядок із файлу правил)
        List<Map.Entry<String, Integer>> sorted = new ArrayList<>(counts.entrySet());
        sorted.sort(Map.Entry.<String, Integer>comparingByValue().reversed());
        Map<String, Integer> result = new LinkedHashMap<>();
        for (Map.Entry<String, Integer> e : sorted) {
            result.put(e.getKey(), e.getValue());
        }
        return result;
    }

    /** Відмічені записи: від найсерйознішого до найменшого, далі за IP і за часом. */
    private List<LogEntry> getFlaggedEntries() {
        List<LogEntry> result = new ArrayList<>();
        for (LogEntry entry : entries) {
            if (isFlagged(entry)) {
                result.add(entry);
            }
        }
        // Запис відмічений, отже його рівень точно є в правилах, тому get() безпечний
        result.sort(Comparator
                .comparingInt((LogEntry e) -> rulebook.severityOf(e.level()).get()).reversed()
                .thenComparing(LogEntry::ip)
                .thenComparing(LogEntry::timestamp));
        return result;
    }

    /** Підозрілі IP (є хоча б один відмічений запис) із загальною кількістю їхніх записів. */
    private List<IpCount> getSuspiciousIps() {
        // За один прохід рахуємо ВСІ записи кожного IP
        Map<String, Integer> totalPerIp = new LinkedHashMap<>();
        // Запам'ятовуємо IP, у яких є хоча б один відмічений запис (Set не дублює)
        Set<String> suspicious = new LinkedHashSet<>();
        for (LogEntry entry : entries) {
            totalPerIp.merge(entry.ip(), 1, Integer::sum);
            if (isFlagged(entry)) {
                suspicious.add(entry.ip());
            }
        }
        List<IpCount> result = new ArrayList<>();
        for (String ip : suspicious) {
            result.add(new IpCount(ip, totalPerIp.get(ip)));
        }
        // Від найбільшої кількості записів до найменшої
        result.sort(Comparator.comparingInt(IpCount::count).reversed());
        return result;
    }

    /** Записи, чий рівень відсутній у правилах (наприклад CRIT, DEBUG або "info" з малої літери). */
    private List<UnknownPattern> getUnknownPatterns() {
        List<UnknownPattern> unknown = new ArrayList<>();
        // Перевіряємо ВСІ коректні записи, а не лише відмічені:
        // серед відмічених невідомих рівнів бути не може
        for (LogEntry entry : entries) {
            if (rulebook.severityOf(entry.level()).isEmpty()) {
                // lineNumber() — справжній номер рядка у файлі (з урахуванням пошкоджених і порожніх)
                unknown.add(new UnknownPattern(entry.lineNumber(), entry.rawLine()));
            }
        }
        return unknown;
    }

    /** Збирає всі результати аналізу в один об'єкт Findings. */
    public Findings analyze() {
        return new Findings(getActivitySummary(), getFlaggedEntries(), getSuspiciousIps(),
                getUnknownPatterns(), malformed);
    }
}