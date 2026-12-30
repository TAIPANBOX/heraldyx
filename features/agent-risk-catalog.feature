Feature: A rising risk level is one mail
  agent_risk is idryx's one level for one agent (agent-passport SPEC 6.2). A
  level restated, falling or unread is for the daily summary.

  Scenario: The level rises to high or critical
    Given an agent_risk record whose level is above its previous one and is high or critical
    When it is read
    Then one mail goes and names both levels
  # @test:TestARisingRiskLevelIsOneMailNamingBothLevels

  Scenario: The first record of an agent is already high
    Given an agent_risk record at high or critical with no previous level
    When it is read
    Then one mail goes and says no earlier level is on record
  # @test:TestAFirstRiskRecordAtHighOrCriticalIsMailed

  Scenario: The level falls, repeats, is unknown or is restated
    Given an agent_risk record that is not a rise to high or critical
    When it is read under the lowest severity floor
    Then nothing is mailed and the daily summary says which way the level moved
  # @test:TestARefreshOrAFallIsNeverAMail

  Scenario: A word outside the five levels
    Given an agent_risk record with a level or previous level this build does not know
    When it is read
    Then the word is not printed and is not read as baseline
  # @test:TestARiskWordOutsideTheSetIsNeverReadAsBaseline

  Scenario: A record over two days old
    Given an agent_risk record older than 48 hours
    When it is read
    Then it is not mailed and the summary calls the level unknown
  # @test:TestARiskRecordOlderThanTwoDaysIsNotAMail

  Scenario: The same rise twice, then a further one
    Given a rise to high that is read twice and then a rise to critical
    When they are read within the dedup window
    Then two mails go, one for each level reached
  # @test:TestARiskRiseIsDeduplicatedByTheLevelItReached

  Scenario: Two agents rise at once
    Given two agents whose level rises to high in one poll
    When they are read
    Then each gets its own mail
  # @test:TestTwoAgentsRisingAreTwoMails

  Scenario: Reasons stay in idryx
    Given a record carrying reasons, plane names and other members of data
    When its mail is rendered
    Then none of them is in it
  # @test:TestNoRiskReasonReachesTheMail

  Scenario: idryx's risk stream
    Given the file idryx-risk.ndjson
    When a line in it claims a source
    Then only idryx is accepted
  # @test:TestIdryxRiskStreamCarriesIdryxAndNothingElse

  Scenario: The record exactly as idryx writes it
    Given a record that carries the run_id of idryx's own serve process
    When its mail is rendered with a console address
    Then the subject, the first sentence and both links name the agent
  # @test:TestTheRecordIdryxWritesIsOneMailWithAConsoleLink

  Scenario: A hostile agent id in a risk record
    Given an agent id with line breaks, control characters and thousands of bytes
    When its mail is rendered
    Then the id is escaped and bounded and no agent link is offered
  # @test:TestAHostileAgentIDInARiskRecordIsEscapedAndBounded
