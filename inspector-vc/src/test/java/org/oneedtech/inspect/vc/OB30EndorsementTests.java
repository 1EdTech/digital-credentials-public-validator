package org.oneedtech.inspect.vc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.oneedtech.inspect.test.Assertions.assertValid;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.google.common.io.CharSource;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.oneedtech.inspect.core.Inspector.Behavior;
import org.oneedtech.inspect.core.probe.Outcome;
import org.oneedtech.inspect.core.report.Report;
import org.oneedtech.inspect.core.report.ReportItem;
import org.oneedtech.inspect.test.Sample;
import org.oneedtech.inspect.util.resource.Resource;
import org.oneedtech.inspect.util.resource.ResourceType;
import org.oneedtech.inspect.util.resource.StringResource;
import org.oneedtech.inspect.util.resource.context.ResourceContext;
import org.oneedtech.inspect.vc.probe.CredentialParseProbe;
import org.oneedtech.inspect.vc.probe.EmbeddedProofProbe;
import org.oneedtech.inspect.vc.probe.ExternalProofProbe;

/** Open Badges with endorsements, secured as JWTs that are signed while the tests run. */
class OB30EndorsementTests {
  private static final ObjectMapper MAPPER = new ObjectMapper();
  private static OB30Inspector inspector;
  private static KeyPair keyPair;

  @BeforeAll
  static void setup() throws Exception {
    inspector =
        new OB30Inspector.Builder()
            .set(Behavior.TEST_INCLUDE_SUCCESS, true)
            .set(Behavior.VALIDATOR_FAIL_FAST, false)
            .build();
    KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(2048);
    keyPair = generator.generateKeyPair();
  }

  @Test
  void testFailureOfAnEmbeddedEndorsementNamesIt() throws Exception {
    ObjectNode badge = unsignedBadge();
    badge.withArray("endorsement").add(endorsementWithProof());
    assertValid(run(sign(badge)));

    badge.withArray("endorsement").add(unsignedEndorsement());

    assertOnlyProblem(run(sign(badge)), EmbeddedProofProbe.ID, "{badge.jwt/$.endorsement[1]}");
  }

  @Test
  void testFailureOfAnEndorsementOfTheAchievementNamesIt() throws Exception {
    ObjectNode badge = unsignedBadge();
    ((ObjectNode) badge.at("/credentialSubject/achievement"))
        .withArray("endorsement")
        .add(endorsementWithProof())
        .add(unsignedEndorsement());

    assertOnlyProblem(
        run(sign(badge)),
        EmbeddedProofProbe.ID,
        "{badge.jwt/$.credentialSubject.achievement.endorsement[1]}");
  }

  @Test
  void testFailureOfAJwtEndorsementNamesIt() throws Exception {
    String intact = sign(unsignedEndorsement());
    ObjectNode badge = unsignedBadge();
    badge.withArray("endorsementJwt").add(intact);
    assertValid(run(sign(badge)));

    badge.withArray("endorsementJwt").add(withSignatureOf(intact, sign(unsignedBadge())));

    assertOnlyProblem(run(sign(badge)), ExternalProofProbe.ID, "{badge.jwt/$.endorsementJwt[1]}");
  }

  @Test
  void testBadSignatureOfTheBadgeNamesTheBadge() throws Exception {
    ObjectNode badge = unsignedBadge();
    badge.withArray("endorsementJwt").add(sign(unsignedEndorsement()));

    Report report = run(withSignatureOf(sign(badge), sign(unsignedEndorsement())));

    assertOnlyProblem(report, ExternalProofProbe.ID, "{badge.jwt}");
  }

  @Test
  void testEndorsementsAfterAMalformedJwtEndorsementAreStillChecked() throws Exception {
    String intact = sign(unsignedEndorsement());
    ObjectNode badge = unsignedBadge();
    badge
        .withArray("endorsementJwt")
        .add("YQ.YQ.YQ")
        .add(withSignatureOf(intact, sign(unsignedBadge())));

    List<ReportItem> problems = problems(run(sign(badge)));

    assertEquals(2, problems.size(), problems.toString());
    assertProblem(problems.get(0), CredentialParseProbe.ID, "{badge.jwt/$.endorsementJwt[0]}");
    assertProblem(
        problems.get(0),
        CredentialParseProbe.ID,
        "invalid jwt: its payload is not base64url-encoded JSON");
    assertProblem(problems.get(1), ExternalProofProbe.ID, "{badge.jwt/$.endorsementJwt[1]}");
  }

  @Test
  void testJwtEndorsementWithoutCredentialGivesClearMessage() throws Exception {
    ObjectNode badge = unsignedBadge();
    badge.withArray("endorsementJwt").add(sign(MAPPER.createObjectNode().put("name", "none")));

    Report report = run(sign(badge));

    assertOnlyProblem(report, CredentialParseProbe.ID, "{badge.jwt/$.endorsementJwt[0]}");
    assertOnlyProblem(
        report, CredentialParseProbe.ID, "The `vc` claim of the JWT payload is not a credential");
  }

  @Test
  void testEndorsementsOfARefreshedBadgeAreNotRefreshedAgain() throws Exception {
    // its signature is bad, but the endorsement it is refreshed from is valid
    ObjectNode endorsement = unsignedEndorsement();
    endorsement
        .putObject("refreshService")
        .put("id", Samples.OB30.JSON.ENDORSEMENT_VALID.asFileResource().toURI().toString())
        .put("type", "1EdTechCredentialRefresh");
    ObjectNode badge = unsignedBadge();
    badge.withArray("endorsementJwt").add(withSignatureOf(sign(endorsement), sign(badge)));
    String jwt = sign(badge);
    Resource refreshed =
        asResource(jwt).setContext(new ResourceContext(VCInspector.REFRESHED, Boolean.TRUE));

    assertValid(run(jwt));
    assertOnlyProblem(
        inspector.run(refreshed), ExternalProofProbe.ID, "{badge.jwt/$.endorsementJwt[0]}");
  }

  private static Report run(String jwt) {
    return inspector.run(asResource(jwt));
  }

  private static Resource asResource(String jwt) {
    return new StringResource(CharSource.wrap(jwt), "badge.jwt", ResourceType.JWT);
  }

  private static ObjectNode unsignedBadge() throws Exception {
    return read(Samples.OB30.JSON.SIMPLE_JSON).without("proof");
  }

  private static ObjectNode endorsementWithProof() throws Exception {
    return read(Samples.OB30.JSON.ENDORSEMENT_VALID);
  }

  private static ObjectNode unsignedEndorsement() throws Exception {
    return endorsementWithProof().without("proof");
  }

  private static ObjectNode read(Sample sample) throws Exception {
    return (ObjectNode) MAPPER.readTree(sample.asFileResource().asByteSource().read());
  }

  /** An RS256 JWT with the credential in its `vc` claim, and the public key in its header. */
  private static String sign(ObjectNode credential) {
    RSAPublicKey publicKey = (RSAPublicKey) keyPair.getPublic();
    Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
    Map<String, Object> jwk =
        Map.of(
            "kty", "RSA",
            "n", encoder.encodeToString(publicKey.getModulus().toByteArray()),
            "e", encoder.encodeToString(publicKey.getPublicExponent().toByteArray()));
    return JWT.create()
        .withHeader(Map.of("jwk", jwk))
        .withClaim("vc", MAPPER.convertValue(credential, Map.class))
        .sign(Algorithm.RSA256(publicKey, (RSAPrivateKey) keyPair.getPrivate()));
  }

  /** A JWT whose signature was made for another one. */
  private static String withSignatureOf(String jwt, String other) {
    return jwt.substring(0, jwt.lastIndexOf('.')) + other.substring(other.lastIndexOf('.'));
  }

  private static void assertOnlyProblem(Report report, String probeId, String expectedText) {
    List<ReportItem> problems = problems(report);
    assertEquals(1, problems.size(), problems.toString());
    assertProblem(problems.get(0), probeId, expectedText);
  }

  private static void assertProblem(ReportItem problem, String probeId, String expectedText) {
    assertTrue(problem.toString().contains(probeId), problem.toString());
    assertTrue(problem.toString().contains(expectedText), problem.toString());
  }

  private static List<ReportItem> problems(Report report) {
    return report.stream()
        .filter(item -> !item.hadOutcome(Outcome.VALID))
        .collect(Collectors.toList());
  }
}
