package org.oneedtech.inspect.clr;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.oneedtech.inspect.clr.JwtClr.asResource;
import static org.oneedtech.inspect.clr.JwtClr.nestedBadge;
import static org.oneedtech.inspect.clr.JwtClr.sign;
import static org.oneedtech.inspect.clr.JwtClr.unsignedClr;
import static org.oneedtech.inspect.clr.JwtClr.unsignedEndorsement;
import static org.oneedtech.inspect.clr.JwtClr.withSignatureOf;
import static org.oneedtech.inspect.test.Assertions.assertInvalid;
import static org.oneedtech.inspect.test.Assertions.assertValid;

import java.util.List;
import java.util.stream.Collectors;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.oneedtech.inspect.clr.JwtClr.PayloadShape;
import org.oneedtech.inspect.core.Inspector.Behavior;
import org.oneedtech.inspect.core.probe.Outcome;
import org.oneedtech.inspect.core.report.Report;
import org.oneedtech.inspect.core.report.ReportItem;
import org.oneedtech.inspect.vc.probe.EmbeddedProofProbe;
import org.oneedtech.inspect.vc.probe.ExternalProofProbe;

import com.fasterxml.jackson.databind.node.ObjectNode;

/** CLRs with a JWT proof, and the proofs of what is nested in them. */
class CLR20JwtTests {
	private static final String NESTED_BADGE_LOCATION = "$.credentialSubject.verifiableCredential[0]";
	private static CLR20Inspector validator;

	@BeforeAll
	static void setup() {
		validator = new CLR20Inspector.Builder()
				.set(Behavior.TEST_INCLUDE_SUCCESS, true)
				.set(Behavior.VALIDATOR_FAIL_FAST, false)
				.build();
	}

	@Test
	void testVcClaimWithIntactNestedBadgeIsValid() throws Exception {
		assertValid(validator.run(asResource(sign(unsignedClr(), PayloadShape.VC_CLAIM))));
	}

	@Test
	void testVcClaimWithTamperedNestedBadgeIsInvalid() throws Exception {
		ObjectNode clr = unsignedClr();
		nestedBadge(clr).put("name", "Tampered Badge");

		Report report = validator.run(asResource(sign(clr, PayloadShape.VC_CLAIM)));

		assertNestedBadgeProofError(report);
	}

	@Test
	void testWholePayloadWithIntactNestedBadgeIsValid() throws Exception {
		assertValid(validator.run(asResource(sign(unsignedClr(), PayloadShape.WHOLE_PAYLOAD))));
	}

	@Test
	void testWholePayloadWithTamperedNestedBadgeIsInvalid() throws Exception {
		ObjectNode clr = unsignedClr();
		nestedBadge(clr).put("name", "Tampered Badge");

		Report report = validator.run(asResource(sign(clr, PayloadShape.WHOLE_PAYLOAD)));

		assertNestedBadgeProofError(report);
	}

	@Test
	void testNestedBadgeWithoutProofIsInvalid() throws Exception {
		ObjectNode clr = unsignedClr();
		nestedBadge(clr).remove("proof");

		Report report = validator.run(asResource(sign(clr, PayloadShape.WHOLE_PAYLOAD)));

		assertNestedBadgeProofError(report);
	}

	@Test
	void testClrSignatureIsVerifiedInBothPayloadShapes() throws Exception {
		for (PayloadShape shape : PayloadShape.values()) {
			String jwt = withSignatureOf(sign(unsignedClr(), shape), sign(unsignedEndorsement(), shape));

			Report report = validator.run(asResource(jwt));

			assertOnlyProblem(report, ExternalProofProbe.ID, "clr.jwt");
		}
	}

	@Test
	void testEmbeddedEndorsementWithoutProofIsInvalid() throws Exception {
		ObjectNode clr = unsignedClr();
		clr.putArray("endorsement").add(unsignedEndorsement());

		Report report = validator.run(asResource(sign(clr, PayloadShape.WHOLE_PAYLOAD)));

		assertOnlyProblem(report, EmbeddedProofProbe.ID, "clr.jwt");
	}

	@Test
	void testJwtEndorsementsAreVerifiedAgainstTheirOwnJwt() throws Exception {
		String intact = sign(unsignedEndorsement(), PayloadShape.VC_CLAIM);
		String tampered = withSignatureOf(intact, sign(unsignedClr(), PayloadShape.VC_CLAIM));

		assertValid(validator.run(asResource(signWithJwtEndorsements(unsignedClr(), intact))));
		assertOnlyProblem(
				validator.run(asResource(signWithJwtEndorsements(unsignedClr(), tampered, intact))),
				ExternalProofProbe.ID, "clr.jwt");
	}

	@Test
	void testTamperedNestedBadgeAfterJwtEndorsementIsInvalid() throws Exception {
		ObjectNode clr = unsignedClr();
		nestedBadge(clr).put("name", "Tampered Badge");

		Report report = validator.run(asResource(
				signWithJwtEndorsements(clr, sign(unsignedEndorsement(), PayloadShape.VC_CLAIM))));

		assertNestedBadgeProofError(report);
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

	private static void assertOnlyProblem(Report report, String probeId, String location) {
		List<ReportItem> problems = report.stream()
				.filter(item -> !item.hadOutcome(Outcome.VALID))
				.collect(Collectors.toList());
		assertEquals(1, problems.size(), problems.toString());
		assertTrue(problems.get(0).toString().contains(probeId), problems.toString());
		assertTrue(problems.get(0).toString().contains(location), problems.toString());
		assertInvalid(report);
	}
}
