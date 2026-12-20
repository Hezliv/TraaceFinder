package tracefinder.model;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Книга правил: відповідність «рівень -> оцінка серйозності».
 * Порівняння точне і чутливе до регістру: "info" не збігається з "INFO".
 */
public final class Rulebook {
    private final Map<String, Integer> scores;

    public Rulebook(Map<String, Integer> scores) {
        // LinkedHashMap зберігає порядок рівнів, як у файлі правил
        this.scores = new LinkedHashMap<>(scores);
    }

    /** Оцінка для рівня або порожньо, якщо рівня немає в правилах. */
    public Optional<Integer> severityOf(String level) {
        return Optional.ofNullable(scores.get(level));
    }

    /** Рівні з правил у тому порядку, в якому вони записані у файлі. */
    public List<String> levels() {
        return new ArrayList<>(scores.keySet());
    }
}
