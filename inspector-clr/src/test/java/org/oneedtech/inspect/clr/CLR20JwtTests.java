package org.oneedtech.inspect.clr;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.oneedtech.inspect.clr.JwtTestSupport.asResource;
import static org.oneedtech.inspect.clr.JwtTestSupport.nestedBadge;
import static org.oneedtech.inspect.clr.JwtTestSupport.sign;
import static org.oneedtech.inspect.clr.JwtTestSupport.unsignedClr;
import static org.oneedtech.inspect.clr.JwtTestSupport.unsignedEndorsement;
import static org.oneedtech.inspect.clr.JwtTestSupport.withSignatureOf;
import static org.oneedtech.inspect.test.Assertions.assertInvalid;
import static org.oneedtech.inspect.test.Assertions.assertValid;

import java.util.List;
import java.util.stream.Collectors;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.oneedtech.inspect.clr.JwtTestSupport.PayloadShape;
import org.oneedtech.inspect.core.Inspector.Behavior;
import org.oneedtech.inspect.core.probe.Outcome;
import org.oneedtech.inspect.core.report.Report;
import org.oneedtech.inspect.core.report.ReportItem;
import org.oneedtech.inspect.vc.probe.CredentialParseProbe;
import org.oneedtech.inspect.vc.probe.EmbeddedProofProbe;
import org.oneedtech.inspect.vc.probe.ExternalProofProbe;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

/** CLRs with a JWT proof, and the proofs of what is nested in them. */
class CLR20JwtTests {
	private static final String NESTED_BADGE_LOCATION = "$.credentialSubject.verifiableCredential[0]";
	private static CLR20Inspector inspector;

	@BeforeAll
	static void setup() {
		inspector = new CLR20Inspector.Builder()
				.set(Behavior.TEST_INCLUDE_SUCCESS, true)
				.set(Behavior.VALIDATOR_FAIL_FAST, false)
				.build();
	}

	@Test
	void testVcClaimWithIntactNestedBadgeIsValid() throws Exception {
		assertValid(inspector.run(asResource(sign(unsignedClr(), PayloadShape.VC_CLAIM))));
	}

	@Test
	void testVcClaimWithTamperedNestedBadgeIsInvalid() throws Exception {
		ObjectNode clr = unsignedClrWithTamperedBadge();

		Report report = inspector.run(asResource(sign(clr, PayloadShape.VC_CLAIM)));

		assertNestedBadgeProofError(report);
	}

	@Test
	void testWholePayloadWithIntactNestedBadgeIsValid() throws Exception {
		assertValid(inspector.run(asResource(sign(unsignedClr(), PayloadShape.WHOLE_PAYLOAD))));
	}

	@Test
	void testWholePayloadWithTamperedNestedBadgeIsInvalid() throws Exception {
		ObjectNode clr = unsignedClrWithTamperedBadge();

		Report report = inspector.run(asResource(sign(clr, PayloadShape.WHOLE_PAYLOAD)));

		assertNestedBadgeProofError(report);
	}

	@Test
	void testNestedBadgeWithoutProofIsInvalid() throws Exception {
		ObjectNode clr = unsignedClr();
		nestedBadge(clr).remove("proof");

		Report report = inspector.run(asResource(sign(clr, PayloadShape.WHOLE_PAYLOAD)));

		assertNestedBadgeProofError(report);
	}

	@Test
	void testClrSignatureIsVerifiedInBothPayloadShapes() throws Exception {
		for (PayloadShape shape : PayloadShape.values()) {
			String jwt = withSignatureOf(sign(unsignedClr(), shape), sign(unsignedEndorsement(), shape));

			Report report = inspector.run(asResource(jwt));

			assertOnlyProblem(report, ExternalProofProbe.ID, "clr.jwt");
		}
	}

	@Test
	void testEmbeddedEndorsementWithoutProofIsInvalid() throws Exception {
		ObjectNode clr = unsignedClr();
		clr.putArray("endorsement").add(unsignedEndorsement());

		Report report = inspector.run(asResource(sign(clr, PayloadShape.WHOLE_PAYLOAD)));

		assertOnlyProblem(report, EmbeddedProofProbe.ID, "clr.jwt");
	}

	@Test
	void testJwtEndorsementsAreVerifiedAgainstTheirOwnJwt() throws Exception {
		String intact = sign(unsignedEndorsement(), PayloadShape.VC_CLAIM);
		String tampered = withSignatureOf(intact, sign(unsignedClr(), PayloadShape.VC_CLAIM));

		assertValid(inspector.run(asResource(signWithJwtEndorsements(unsignedClr(), intact))));
		assertOnlyProblem(
				inspector.run(asResource(signWithJwtEndorsements(unsignedClr(), tampered, intact))),
				ExternalProofProbe.ID, "clr.jwt");
	}

	@Test
	void testTamperedNestedBadgeAfterJwtEndorsementIsInvalid() throws Exception {
		ObjectNode clr = unsignedClrWithTamperedBadge();

		Report report = inspector.run(asResource(
				signWithJwtEndorsements(clr, sign(unsignedEndorsement(), PayloadShape.VC_CLAIM))));

		assertNestedBadgeProofError(report);
	}

	@Test
	void testJwtWithoutCredentialGivesClearMessage() throws Exception {
		ObjectNode noCredential = new ObjectMapper().createObjectNode().put("iss", "https://example.edu");

		Report wholePayload = inspector.run(asResource(sign(noCredential, PayloadShape.WHOLE_PAYLOAD)));
		Report vcClaim = inspector.run(asResource(sign(noCredential, PayloadShape.VC_CLAIM)));

		assertOnlyProblem(wholePayload, CredentialParseProbe.ID, "JWT payload has no `vc` claim and is not a credential itself");
		assertOnlyProblem(vcClaim, CredentialParseProbe.ID, "The `vc` claim of the JWT payload is not a credential");
	}

	private static ObjectNode unsignedClrWithTamperedBadge() throws Exception {
		ObjectNode clr = unsignedClr();
		nestedBadge(clr).put("name", "Tampered Badge");
		return clr;
	}

	private static String signWithJwtEndorsements(ObjectNode clr, String... endorsements) throws Exception {
		for (String endorsement : endorsements) {
			clr.withArray("endorsementJwt").add(endorsement);
		}
		return sign(clr, PayloadShape.WHOLE_PAYLOAD);
	}

	private static void assertNestedBadgeProofError(Report report) {
		assertOnlyProblem(report, EmbeddedProofProbe.ID, NESTED_BADGE_LOCATION);
	}

	private static void assertOnlyProblem(Report report, String probeId, String expectedText) {
		List<ReportItem> problems = report.stream()
				.filter(item -> !item.hadOutcome(Outcome.VALID))
				.collect(Collectors.toList());
		assertEquals(1, problems.size(), problems.toString());
		assertTrue(problems.get(0).toString().contains(probeId), problems.toString());
		assertTrue(problems.get(0).toString().contains(expectedText), problems.toString());
		assertInvalid(report);
	}
}
