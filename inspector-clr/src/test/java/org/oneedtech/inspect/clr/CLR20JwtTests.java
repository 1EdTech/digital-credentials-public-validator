package org.oneedtech.inspect.clr;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.oneedtech.inspect.clr.JwtTestSupport.asResource;
import static org.oneedtech.inspect.clr.JwtTestSupport.asVc11;
import static org.oneedtech.inspect.clr.JwtTestSupport.endorsementWithProof;
import static org.oneedtech.inspect.clr.JwtTestSupport.nestedBadge;
import static org.oneedtech.inspect.clr.JwtTestSupport.sign;
import static org.oneedtech.inspect.clr.JwtTestSupport.unsignedBadge;
import static org.oneedtech.inspect.clr.JwtTestSupport.unsignedClr;
import static org.oneedtech.inspect.clr.JwtTestSupport.unsignedClrNesting;
import static org.oneedtech.inspect.clr.JwtTestSupport.unsignedClrWithBadgeObject;
import static org.oneedtech.inspect.clr.JwtTestSupport.unsignedEndorsement;
import static org.oneedtech.inspect.clr.JwtTestSupport.unsignedVc11ClrWithBadgeObject;
import static org.oneedtech.inspect.clr.JwtTestSupport.withSignatureOf;
import static org.oneedtech.inspect.test.Assertions.assertInvalid;
import static org.oneedtech.inspect.test.Assertions.assertValid;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.oneedtech.inspect.clr.JwtTestSupport.PayloadShape;
import org.oneedtech.inspect.core.Inspector.Behavior;
import org.oneedtech.inspect.core.probe.Outcome;
import org.oneedtech.inspect.core.probe.Probe;
import org.oneedtech.inspect.core.probe.RunContext;
import org.oneedtech.inspect.core.probe.json.JsonSchemaProbe;
import org.oneedtech.inspect.core.report.Report;
import org.oneedtech.inspect.core.report.ReportItem;
import org.oneedtech.inspect.core.report.ReportItems;
import org.oneedtech.inspect.schema.Catalog;
import org.oneedtech.inspect.schema.SchemaKey;
import org.oneedtech.inspect.util.resource.ResourceType;
import org.oneedtech.inspect.util.resource.StringResource;
import org.oneedtech.inspect.vc.VerifiableCredential;
import org.oneedtech.inspect.vc.probe.CredentialParseProbe;
import org.oneedtech.inspect.vc.probe.EmbeddedProofProbe;
import org.oneedtech.inspect.vc.probe.ExternalProofProbe;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.google.common.io.CharSource;

/** CLRs with a JWT proof, and the proofs of what is nested in them. */
class CLR20JwtTests {
	private static final String NESTED_CREDENTIAL_LOCATION = "$.credentialSubject.verifiableCredential[0]";
	private static CLR20Inspector inspector;

	@BeforeAll
	static void setup() {
		inspector = new CLR20Inspector.Builder()
				.set(Behavior.TEST_INCLUDE_SUCCESS, true)
				.set(Behavior.VALIDATOR_FAIL_FAST, false)
				.build();
	}

	@Test
	void testNestedJwsIsValidInBothPayloadShapes() throws Exception {
		for (PayloadShape clrShape : PayloadShape.values()) {
			for (PayloadShape badgeShape : PayloadShape.values()) {
				ObjectNode clr = unsignedClrNesting(sign(unsignedBadge(), badgeShape));

				assertValid(inspector.run(asResource(sign(clr, clrShape))));
			}
		}
	}

	@Test
	void testSingleNestedJwsOutsideAnArrayIsValid() throws Exception {
		ObjectNode clr = unsignedClr();
		((ObjectNode) clr.get("credentialSubject"))
				.put("verifiableCredential", sign(unsignedBadge(), PayloadShape.WHOLE_PAYLOAD));

		assertValid(inspector.run(asResource(sign(clr, PayloadShape.WHOLE_PAYLOAD))));
	}

	@Test
	void testNestedJwsWithBadSignatureIsInvalidInBothPayloadShapes() throws Exception {
		for (PayloadShape shape : PayloadShape.values()) {
			String intact = sign(unsignedBadge(), shape);
			ObjectNode clr = unsignedClrNesting(intact, withSignatureOf(intact, sign(unsignedEndorsement(), shape)));

			Report report = inspector.run(asResource(sign(clr, shape)));

			assertOnlyProblem(report, ExternalProofProbe.ID, "$.credentialSubject.verifiableCredential[1]");
		}
	}

	@Test
	void testNestedJwsOfAnotherCredentialTypeWithBadSignatureIsInvalid() throws Exception {
		String intact = sign(unsignedEndorsement(), PayloadShape.WHOLE_PAYLOAD);
		String tampered = withSignatureOf(intact, sign(unsignedBadge(), PayloadShape.WHOLE_PAYLOAD));

		assertValid(inspector.run(asResource(sign(unsignedClrNesting(intact), PayloadShape.WHOLE_PAYLOAD))));
		assertOnlyProblem(
				inspector.run(asResource(sign(unsignedClrNesting(tampered), PayloadShape.WHOLE_PAYLOAD))),
				ExternalProofProbe.ID, NESTED_CREDENTIAL_LOCATION);
	}

	@Test
	void testNestedStringThatIsNotAJwsGivesClearMessage() throws Exception {
		//the schema only looks at the characters, so it accepts the second one
		Report noJws = inspector.run(asResource(sign(unsignedClrNesting("not a jws"), PayloadShape.WHOLE_PAYLOAD)));
		Report noJson = inspector.run(asResource(sign(unsignedClrNesting("YQ.YQ.YQ"), PayloadShape.WHOLE_PAYLOAD)));

		assertProblems(noJws, JsonSchemaProbe.ID, CredentialParseProbe.ID);
		assertTrue(problems(noJws).get(1).toString().contains("invalid jwt: it must have three parts"), problems(noJws).toString());
		assertOnlyProblem(noJson, CredentialParseProbe.ID, NESTED_CREDENTIAL_LOCATION);
		assertOnlyProblem(noJson, CredentialParseProbe.ID, "invalid jwt: its payload is not base64url-encoded JSON");
	}

	@Test
	void testCredentialsAfterANestedStringThatIsNotAJwsAreStillChecked() throws Exception {
		String intact = sign(unsignedBadge(), PayloadShape.WHOLE_PAYLOAD);
		String tampered = withSignatureOf(intact, sign(unsignedEndorsement(), PayloadShape.WHOLE_PAYLOAD));

		Report report = inspector.run(asResource(sign(unsignedClrNesting("YQ.YQ.YQ", tampered), PayloadShape.WHOLE_PAYLOAD)));

		assertProblems(report, CredentialParseProbe.ID, ExternalProofProbe.ID);
	}

	@Test
	void testNestedObjectIsInvalidInBothPayloadShapes() throws Exception {
		for (PayloadShape shape : PayloadShape.values()) {
			Report report = inspector.run(asResource(sign(unsignedClrWithBadgeObject(), shape)));

			assertOnlyProblem(report, JsonSchemaProbe.ID, "clrcredentialjwtpayload_schema.json");
		}
	}

	@Test
	void testNestedValueThatIsNeitherAStringNorACredentialGivesClearMessage() throws Exception {
		//the schema accepts this one, because it allows a map of languages wherever it allows a string
		ObjectNode clr = unsignedClrNesting();
		clr.withObject("/credentialSubject").withArray("verifiableCredential")
				.addObject().put("en", sign(unsignedBadge(), PayloadShape.WHOLE_PAYLOAD));

		Report report = inspector.run(asResource(sign(clr, PayloadShape.WHOLE_PAYLOAD)));

		assertOnlyProblem(report, CredentialParseProbe.ID, NESTED_CREDENTIAL_LOCATION);
		assertOnlyProblem(report, CredentialParseProbe.ID, "it has no @context");
	}

	@Test
	void testDeclaredSchemasThatForbidNestedStringsAreNotRun() throws Exception {
		for (SchemaKey declared : List.of(Catalog.CLR_20_CLRCREDENTIAL_JSON, Catalog.CLR_20_ANY_CLRCREDENTIAL_JSON)) {
			ObjectNode clr = unsignedClr();
			clr.putObject("credentialSchema")
					.put("id", declared.getCanonicalURI())
					.put("type", "1EdTechJsonSchemaValidator2019");

			assertValid(inspector.run(asResource(sign(clr, PayloadShape.WHOLE_PAYLOAD))));
		}
	}

	@Test
	void testEmbeddedProofOfNestedObjectIsStillVerified() throws Exception {
		ObjectNode tampered = unsignedClrWithBadgeObject();
		nestedBadge(tampered).put("name", "Tampered Badge");
		ObjectNode withoutProof = unsignedClrWithBadgeObject();
		nestedBadge(withoutProof).remove("proof");
		//the JWT of an endorsement must not be taken as the proof of the nested badge
		tampered.withArray("endorsementJwt").add(sign(unsignedEndorsement(), PayloadShape.VC_CLAIM));

		for (PayloadShape shape : PayloadShape.values()) {
			assertProblems(inspector.run(asResource(sign(tampered, shape))), JsonSchemaProbe.ID, EmbeddedProofProbe.ID);
			assertProblems(inspector.run(asResource(sign(withoutProof, shape))), JsonSchemaProbe.ID, EmbeddedProofProbe.ID);
		}
	}

	@Test
	void testVc11NestedJwsIsAcceptedInBothPayloadShapes() throws Exception {
		for (PayloadShape clrShape : PayloadShape.values()) {
			for (PayloadShape badgeShape : PayloadShape.values()) {
				ObjectNode clr = asVc11(unsignedClrNesting(sign(asVc11(unsignedBadge()), badgeShape)));

				assertNoErrors(inspector.run(asResource(sign(clr, clrShape))));
			}
		}
	}

	@Test
	void testVc11SingleNestedJwsOutsideAnArrayIsAccepted() throws Exception {
		ObjectNode clr = asVc11(unsignedClr());
		((ObjectNode) clr.get("credentialSubject"))
				.put("verifiableCredential", sign(asVc11(unsignedBadge()), PayloadShape.WHOLE_PAYLOAD));

		assertNoErrors(inspector.run(asResource(sign(clr, PayloadShape.WHOLE_PAYLOAD))));
	}

	@Test
	void testVc11NestedJwsWithBadSignatureIsInvalidInBothPayloadShapes() throws Exception {
		for (PayloadShape shape : PayloadShape.values()) {
			String intact = sign(asVc11(unsignedBadge()), shape);
			String tampered = withSignatureOf(intact, sign(unsignedEndorsement(), shape));

			Report report = inspector.run(asResource(sign(asVc11(unsignedClrNesting(intact, tampered)), shape)));

			assertOnlyError(report, ExternalProofProbe.ID, "$.credentialSubject.verifiableCredential[1]");
		}
	}

	@Test
	void testVc11CredentialsAfterANestedStringThatIsNotAJwsAreStillChecked() throws Exception {
		String intact = sign(asVc11(unsignedBadge()), PayloadShape.WHOLE_PAYLOAD);
		String tampered = withSignatureOf(intact, sign(unsignedEndorsement(), PayloadShape.WHOLE_PAYLOAD));
		ObjectNode clr = asVc11(unsignedClrNesting("YQ.YQ.YQ", tampered));

		List<ReportItem> errors = errors(inspector.run(asResource(sign(clr, PayloadShape.WHOLE_PAYLOAD))));

		assertEquals(2, errors.size(), errors.toString());
		assertTrue(errors.get(0).toString().contains("invalid jwt: its payload is not base64url-encoded JSON"), errors.toString());
		assertTrue(errors.get(1).toString().contains(ExternalProofProbe.ID), errors.toString());
		assertTrue(errors.get(1).toString().contains("$.credentialSubject.verifiableCredential[1]"), errors.toString());
	}

	@Test
	void testVc11NestedObjectIsInvalidInBothPayloadShapes() throws Exception {
		for (PayloadShape shape : PayloadShape.values()) {
			Report report = inspector.run(asResource(sign(unsignedVc11ClrWithBadgeObject(), shape)));

			assertOnlyError(report, JsonSchemaProbe.ID, "clrcredentialjwtpayloadv1p1_schema.json");
		}
	}

	@Test
	void testVc11DeclaredSchemasThatForbidNestedStringsAreNotRun() throws Exception {
		for (SchemaKey declared : List.of(Catalog.CLR_20_CLRCREDENTIAL_JSON, Catalog.CLR_20_ANY_CLRCREDENTIAL_JSON)) {
			ObjectNode clr = asVc11(unsignedClr());
			clr.putObject("credentialSchema")
					.put("id", declared.getCanonicalURI())
					.put("type", "1EdTechJsonSchemaValidator2019");

			assertNoErrors(inspector.run(asResource(sign(clr, PayloadShape.WHOLE_PAYLOAD))));
		}
	}

	@Test
	void testNestedJwsOfTheOtherVcVersionIsAccepted() throws Exception {
		String vc20Badge = sign(unsignedBadge(), PayloadShape.WHOLE_PAYLOAD);
		String vc11Badge = sign(asVc11(unsignedBadge()), PayloadShape.VC_CLAIM);

		assertNoErrors(inspector.run(asResource(sign(asVc11(unsignedClrNesting(vc20Badge)), PayloadShape.VC_CLAIM))));
		assertNoErrors(inspector.run(asResource(sign(unsignedClrNesting(vc11Badge), PayloadShape.WHOLE_PAYLOAD))));
	}

	@Test
	void testClrWithEmbeddedProofCannotNestAJws() throws Exception {
		ObjectNode clr = unsignedClr();

		Report report = inspector.run(new StringResource(CharSource.wrap(clr.toString()), "clr.json", ResourceType.JSON));

		assertProblems(report, JsonSchemaProbe.ID, EmbeddedProofProbe.ID);
	}

	@Test
	void testClrSignatureIsVerifiedInBothPayloadShapes() throws Exception {
		for (PayloadShape shape : PayloadShape.values()) {
			String jwt = withSignatureOf(sign(unsignedClr(), shape), sign(unsignedEndorsement(), shape));

			Report report = inspector.run(asResource(jwt));

			assertOnlyProblem(report, ExternalProofProbe.ID, "{clr.jwt}");
		}
	}

	@Test
	void testFailureOfAnEmbeddedEndorsementNamesIt() throws Exception {
		ObjectNode clr = unsignedClr();
		clr.putArray("endorsement").add(endorsementWithProof());
		assertValid(inspector.run(asResource(sign(clr, PayloadShape.WHOLE_PAYLOAD))));

		clr.withArray("endorsement").add(unsignedEndorsement());
		Report report = inspector.run(asResource(sign(clr, PayloadShape.WHOLE_PAYLOAD)));

		assertOnlyProblem(report, EmbeddedProofProbe.ID, "{clr.jwt/$.endorsement[1]}");
	}

	@Test
	void testJwtEndorsementsAreVerifiedAgainstTheirOwnJwt() throws Exception {
		String intact = sign(unsignedEndorsement(), PayloadShape.VC_CLAIM);
		String tampered = withSignatureOf(intact, sign(unsignedClr(), PayloadShape.VC_CLAIM));

		assertValid(inspector.run(asResource(signWithJwtEndorsements(unsignedClr(), intact))));
		assertOnlyProblem(
				inspector.run(asResource(signWithJwtEndorsements(unsignedClr(), intact, tampered))),
				ExternalProofProbe.ID, "{clr.jwt/$.endorsementJwt[1]}");
	}

	@Test
	void testMalformedJwtEndorsementDoesNotHideOtherProblems() throws Exception {
		String badge = sign(unsignedBadge(), PayloadShape.WHOLE_PAYLOAD);
		String endorsement = sign(unsignedEndorsement(), PayloadShape.VC_CLAIM);
		ObjectNode clr = unsignedClrNesting(withSignatureOf(badge, endorsement));
		List<VerifiableCredential> seenByUserProbe = new ArrayList<>();
		CLR20Inspector.Builder builder = new CLR20Inspector.Builder().set(Behavior.VALIDATOR_FAIL_FAST, false);
		builder.add(new Probe<VerifiableCredential>("UserProbe", "User probe") {
			@Override
			public ReportItems run(VerifiableCredential credential, RunContext ctx) {
				seenByUserProbe.add(credential);
				return success(ctx);
			}
		});

		Report report = builder.build().run(asResource(
				signWithJwtEndorsements(clr, "YQ.YQ.YQ", withSignatureOf(endorsement, badge))));

		assertProblems(report, CredentialParseProbe.ID, ExternalProofProbe.ID, ExternalProofProbe.ID);
		List<ReportItem> problems = problems(report);
		assertTrue(problems.get(0).toString().contains("{clr.jwt/$.endorsementJwt[0]}"), problems.toString());
		assertTrue(problems.get(0).toString().contains("invalid jwt: its payload is not base64url-encoded JSON"), problems.toString());
		assertTrue(problems.get(1).toString().contains("{clr.jwt/$.endorsementJwt[1]}"), problems.toString());
		assertTrue(problems.get(2).toString().contains(NESTED_CREDENTIAL_LOCATION), problems.toString());
		assertEquals(1, seenByUserProbe.size());
	}

	@Test
	void testJwtEndorsementWithoutCredentialGivesClearMessage() throws Exception {
		ObjectNode noCredential = new ObjectMapper().createObjectNode().put("iss", "https://example.edu");

		Report report = inspector.run(asResource(
				signWithJwtEndorsements(unsignedClr(), sign(noCredential, PayloadShape.WHOLE_PAYLOAD))));

		assertOnlyProblem(report, CredentialParseProbe.ID, "{clr.jwt/$.endorsementJwt[0]}");
		assertOnlyProblem(report, CredentialParseProbe.ID, "JWT payload has no `vc` claim and is not a credential itself");
	}

	@Test
	void testJwtWithoutCredentialGivesClearMessage() throws Exception {
		ObjectNode noCredential = new ObjectMapper().createObjectNode().put("iss", "https://example.edu");

		Report wholePayload = inspector.run(asResource(sign(noCredential, PayloadShape.WHOLE_PAYLOAD)));
		Report vcClaim = inspector.run(asResource(sign(noCredential, PayloadShape.VC_CLAIM)));

		assertOnlyProblem(wholePayload, CredentialParseProbe.ID, "JWT payload has no `vc` claim and is not a credential itself");
		assertOnlyProblem(vcClaim, CredentialParseProbe.ID, "The `vc` claim of the JWT payload is not a credential");
	}

	private static String signWithJwtEndorsements(ObjectNode clr, String... endorsements) throws Exception {
		for (String endorsement : endorsements) {
			clr.withArray("endorsementJwt").add(endorsement);
		}
		return sign(clr, PayloadShape.WHOLE_PAYLOAD);
	}

	private static void assertOnlyProblem(Report report, String probeId, String expectedText) {
		assertProblems(report, probeId);
		assertTrue(problems(report).get(0).toString().contains(expectedText), problems(report).toString());
	}

	/** The report has exactly one problem from each of these probes, in this order. */
	private static void assertProblems(Report report, String... probeIds) {
		List<ReportItem> problems = problems(report);
		assertEquals(probeIds.length, problems.size(), problems.toString());
		for (int i = 0; i < probeIds.length; i++) {
			assertTrue(problems.get(i).toString().contains(probeIds[i]), problems.toString());
		}
		assertInvalid(report);
	}

	/** Like assertOnlyProblem, but for a report that may have warnings as well. */
	private static void assertOnlyError(Report report, String probeId, String expectedText) {
		List<ReportItem> errors = errors(report);
		assertEquals(1, errors.size(), errors.toString());
		assertTrue(errors.get(0).toString().contains(probeId), errors.toString());
		assertTrue(errors.get(0).toString().contains(expectedText), errors.toString());
		assertInvalid(report);
	}

	/** Nothing but warnings: every VC 1.1 credential gets one for its @context. */
	private static void assertNoErrors(Report report) {
		assertEquals(List.of(), errors(report));
	}

	private static List<ReportItem> problems(Report report) {
		return report.stream()
				.filter(item -> !item.hadOutcome(Outcome.VALID))
				.collect(Collectors.toList());
	}

	private static List<ReportItem> errors(Report report) {
		return problems(report).stream()
				.filter(item -> !item.hadOutcome(Outcome.WARNING))
				.collect(Collectors.toList());
	}
}
