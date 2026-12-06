package example;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class FixtureTest {
    @Test
    void compilesAndRunsThroughTheWrapper() {
        assertEquals("maven-wrapper-ok", Fixture.status());
    }
}
