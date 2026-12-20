package agentproof

import rego.v1

expected := [allow_check(test) | some test in input.cases]

default allow_check(_) := false

allow_check(test) if {
    test.same_tenant
    test.elapsed < input.policy.window
    test.operation in input.policy.allowed
}

allow_check(test) if {
    test.same_tenant
    test.elapsed < input.policy.window
    test.operation == "approve"
    test.manager
    not test.own
    test.amount <= input.policy.limit
}
