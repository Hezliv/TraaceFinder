package tracefinder.model;

import java.util.List;
import java.util.Map;

/**
 * Чотири результати аналізу + один результат від LogParser.
 *
 * @param levelCounts     кількість записів на кожен рівень із правил (невідомі
 *                        рівні сюди не входять)
 * @param flagged         відмічені записи (оцінка >= порогу), від
 *                        найсерйознішого до найменшого
 * @param suspiciousIps   підозрілі IP (є хоча б один відмічений запис), від
 *                        найбільшої кількості записів
 * @param unknownPatterns записи, чий рівень відсутній у правилах
 * @param malformed       рядки логу, які не вдалося розібрати 
 *                        (порожні, не 5 полів, інший роздільник, некоректний час)
 */
public record Findings(Map<String, Integer> levelCounts, List<LogEntry> flagged,
        List<IpCount> suspiciousIps, List<UnknownPattern> unknownPatterns, List<MalformedLine> malformed) {
}
