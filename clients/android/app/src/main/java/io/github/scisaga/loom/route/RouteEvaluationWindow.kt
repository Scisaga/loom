package io.github.scisaga.loom.route

/** Validity of a confirmed evaluation with the same runtime inputs. */
internal data class RouteEvaluationWindow(
    val wallStart: Long,
    val wallEnd: Long,
    val elapsedStart: Long,
    val elapsedEnd: Long,
) {
    fun covers(wall: Long, elapsed: Long): Boolean =
        wall >= wallStart && wall < wallEnd && elapsed >= elapsedStart && elapsed < elapsedEnd

    fun intersect(other: RouteEvaluationWindow): RouteEvaluationWindow = RouteEvaluationWindow(
        maxOf(wallStart, other.wallStart), minOf(wallEnd, other.wallEnd),
        maxOf(elapsedStart, other.elapsedStart), minOf(elapsedEnd, other.elapsedEnd),
    )
}
