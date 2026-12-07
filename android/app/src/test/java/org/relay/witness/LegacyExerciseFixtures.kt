package org.relay.witness

object Logic {
    fun and(values:List<Truth>)=listOf(Truth.INVALID,Truth.CONFLICT,Truth.UNSUPPORTED,Truth.FALSE,Truth.STALE,Truth.UNKNOWN,Truth.TRUE).first { it in values }
    fun or(values:List<Truth>)=listOf(Truth.INVALID,Truth.CONFLICT,Truth.UNSUPPORTED,Truth.TRUE,Truth.STALE,Truth.UNKNOWN,Truth.FALSE).first { it in values }
    fun verdict(v:Truth)=when(v) { Truth.TRUE->Verdict.SUPPORTED; Truth.FALSE->Verdict.BLOCKED; Truth.UNKNOWN->Verdict.INCOMPLETE; Truth.CONFLICT->Verdict.CONFLICTED; Truth.STALE->Verdict.STALE; Truth.UNSUPPORTED->Verdict.UNSUPPORTED; Truth.INVALID->Verdict.INVALID }
}

object ExerciseEvaluator {
    /** Restricted to the built-in contract and the authenticated local exercise source. */
    fun evaluate(observations:List<Observation>):Evaluation {
        val values=requirements.associate { req ->
            val atoms=observations.filter { it.predicate==req.predicate && it.active }
            val latest=atoms.maxOfOrNull { it.sequence }
            val selected=atoms.filter { it.sequence==latest }
            val value=when {
                selected.isEmpty()->Truth.UNKNOWN
                selected.map { it.value }.distinct().size>1->Truth.CONFLICT
                req.number -> selected.first().value.toLongOrNull()?.let { if(it>=50)Truth.TRUE else Truth.FALSE } ?: Truth.INVALID
                selected.first().value=="true"->Truth.TRUE
                selected.first().value=="false"->Truth.FALSE
                else->Truth.INVALID
            }
            req.predicate to value
        }
        val state=Logic.verdict(Logic.and(listOf(values.getValue(1),values.getValue(2),Logic.or(listOf(values.getValue(3),values.getValue(4))))))
        val reason=when(state) {
            Verdict.SUPPORTED->"Capacity, water and one power source meet this exercise contract."
            Verdict.BLOCKED->"A recorded observation does not meet the displayed requirements."
            Verdict.INCOMPLETE->"More evidence is needed for the displayed requirements."
            Verdict.CONFLICTED->"Competing observations require review."
            else->"Review the recorded evidence and contract."
        }
        return Evaluation(values,state,reason)
    }
}
