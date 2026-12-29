Feature: A tool call with no answer may have run
  tool_call_cancelled and tool_call_outcome are the broker's records about how
  a tool call ended (agent-passport SPEC 6.2).

  Scenario: No answer came, or the broker stopped waiting
    Given a tool_call_outcome with the outcome unknown, abandoned or one this build does not know
    When its mail is rendered
    Then it says the tool may have run and what to check
  # @test:TestAnUnansweredToolCallSaysTheToolMayHaveRun

  Scenario: The caller cancelled the call
    Given a tool_call_cancelled
    When its mail is rendered
    Then it says the tool may have run unless the request never left the broker
  # @test:TestACancelledToolCallSaysWhetherTheToolMayHaveRun
