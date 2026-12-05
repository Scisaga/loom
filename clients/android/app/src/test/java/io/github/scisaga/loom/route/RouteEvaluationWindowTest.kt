package io.github.scisaga.loom.route

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RouteEvaluationWindowTest {
    @Test
    fun reusesAnEvaluationOnlyBeforeEitherDeadlineAndAfterItsReadback() {
        val window = RouteEvaluationWindow(wallStart = 1000, wallEnd = 4000, elapsedStart = 20, elapsedEnd = 200)
        assertTrue(window.covers(wall = 3999, elapsed = 199))
        assertFalse(window.covers(wall = 4000, elapsed = 199))
        assertFalse(window.covers(wall = 3999, elapsed = 200))
        assertFalse(window.covers(wall = 999, elapsed = 199))
        assertFalse(window.covers(wall = 3999, elapsed = 19))
    }

    @Test
    fun everyScopeMustStillBeWithinItsEvaluationWindow() {
        val first = RouteEvaluationWindow(1000, 2500, 20, 400)
        val second = RouteEvaluationWindow(1200, 3000, 30, 200)
        val both = first.intersect(second)
        assertTrue(both.covers(2499, 199))
        assertFalse(both.covers(1199, 199))
        assertFalse(both.covers(1200, 29))
        assertFalse(both.covers(2500, 199))
        assertFalse(both.covers(2499, 200))
    }
}
