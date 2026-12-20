package tracefinder.reading;

import org.junit.jupiter.api.Test;
import tracefinder.TraceFinderException;
import tracefinder.model.Rulebook;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Тести розбору CSV з правилами: коректний файл і всі випадки, коли програма має зупинитись
 * (порожній файл, неправильний заголовок, не 2 колонки, не число, дубль рівня).
 */
class RulebookReaderTest {

    @Test
    void validRulebookKeepsEachLevelWithItsScore() throws TraceFinderException {
        Rulebook rulebook = RulebookReader.parse(List.of("level,severity_score", "INFO,1", "WARN,3", "ALERT,9"));

        assertEquals(List.of("INFO", "WARN", "ALERT"), rulebook.levels());
        assertEquals(1, rulebook.severityOf("INFO").orElseThrow());
        assertEquals(3, rulebook.severityOf("WARN").orElseThrow());
        assertEquals(9, rulebook.severityOf("ALERT").orElseThrow());
    }

    @Test
    void blankLinesInRulebookAreIgnored() throws TraceFinderException {
        Rulebook rulebook = RulebookReader.parse(List.of("level,severity_score", "", "INFO,1", ""));

        assertEquals(List.of("INFO"), rulebook.levels());
    }

    @Test
    void levelNotInRulebookHasNoScore() throws TraceFinderException {
        Rulebook rulebook = RulebookReader.parse(List.of("level,severity_score", "INFO,1"));

        assertTrue(rulebook.severityOf("CRIT").isEmpty());
    }

    @Test
    void emptyFileIsRejected() {
        assertThrows(TraceFinderException.class, () -> RulebookReader.parse(List.of()));
    }

    @Test
    void wrongHeaderIsRejected() {
        assertThrows(TraceFinderException.class,
                () -> RulebookReader.parse(List.of("name,score", "INFO,1")));
    }

    @Test
    void rowWithWrongNumberOfColumnsIsRejected() {
        assertThrows(TraceFinderException.class,
                () -> RulebookReader.parse(List.of("level,severity_score", "INFO,1,extra")));
    }

    @Test
    void nonNumericScoreIsRejected() {
        assertThrows(TraceFinderException.class,
                () -> RulebookReader.parse(List.of("level,severity_score", "INFO,high")));
    }

    @Test
    void duplicateLevelIsRejected() {
        assertThrows(TraceFinderException.class,
                () -> RulebookReader.parse(List.of("level,severity_score", "INFO,1", "INFO,2")));
    }
}
