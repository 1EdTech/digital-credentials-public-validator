package org.oneedtech.inspect.tcp.vc;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.oneedtech.inspect.test.Assertions.assertErrorCount;
import static org.oneedtech.inspect.test.Assertions.assertInvalid;
import static org.oneedtech.inspect.test.Assertions.assertValid;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.oneedtech.inspect.core.Inspector.Behavior;
import org.oneedtech.inspect.core.report.Report;
import org.oneedtech.inspect.test.PrintHelper;
import org.oneedtech.inspect.test.Sample;
import org.oneedtech.inspect.util.resource.ResourceType;

public class TCPInspectorTest {
	private static TCPInspector validator;
	private static boolean verbose = true;

	@BeforeAll
	static void setup() {
		validator = new TCPInspector.Builder()
				.set(Behavior.TEST_INCLUDE_SUCCESS, true)
				.set(Behavior.VALIDATOR_FAIL_FAST, true)
				.build();
	}

	private Report run(Sample sample) throws Exception {
		Report report = validator.run(sample.asFileResource(ResourceType.JSON));
		if(verbose) PrintHelper.print(report, true);
		return report;
	}

	@Test
	void testJobEmbeddedValid() {
		assertDoesNotThrow(()->{
			Report report = run(Samples.TCP.JOB_EMBEDDED_JSON);
			assertValid(report);
		});
	}

	@Test
	void testJobEmbeddedJdxValid() {
		assertDoesNotThrow(()->{
			Report report = run(Samples.TCP.JOB_EMBEDDED_JDX_JSON);
			assertValid(report);
		});
	}

	@Test
	void testSignedOb3() {
		assertDoesNotThrow(()->{
			Report report = run(Samples.TCP.SIGNED_OB3_JSON);
			// TCP proof is valid; the embedded OB3 in verifications[0] has no proof
			assertInvalid(report);
			assertErrorCount(report, 1);
		});
	}

	@Test
	void testOtherSections() {
		assertDoesNotThrow(()->{
			Report report = run(Samples.TCP.OTHER_SECTIONS_JSON);
			// unsigned: missing proof in the TCP and in verifications[0] and [1]
			assertInvalid(report);
			assertErrorCount(report, 3);
		});
	}

	@Test
	void testPortability() {
		assertDoesNotThrow(()->{
			Report report = run(Samples.TCP.UC8_PORTABILITY_JSON);
			// - missing proof in the TCP
			// - embedded OB3 in verifications[0] uses a VC 1.1 @context, which fails the OB 3.0 schema
			// - missing proof in the embedded OB3
			assertInvalid(report);
			assertErrorCount(report, 3);
		});
	}

	@Test
	void testExchanging() {
		assertDoesNotThrow(()->{
			Report report = run(Samples.TCP.UC9_EXCHANGING_JSON);
			// same errors as UC8
			assertInvalid(report);
			assertErrorCount(report, 3);
		});
	}

	@Test
	void testApplying() {
		assertDoesNotThrow(()->{
			Report report = run(Samples.TCP.UC10_APPLYING_JSON);
			// same errors as UC8
			assertInvalid(report);
			assertErrorCount(report, 3);
		});
	}

	@Test
	void testVerificationClr2() {
		assertDoesNotThrow(()->{
			Report report = run(Samples.TCP.VERIFICATION_CLR2_JSON);
			// missing proof in the TCP; the embedded CLR 2.0 only raises warnings
			assertInvalid(report);
			assertErrorCount(report, 1);
		});
	}

	@Test
	void testVerificationEnvelopedJwt() {
		assertDoesNotThrow(()->{
			Report report = run(Samples.TCP.VERIFICATION_ENVELOPED_JWT_JSON);
			// missing proof in the TCP; the enveloped JWT verification is not inspected
			assertInvalid(report);
			assertErrorCount(report, 1);
		});
	}

	@Test
	void testVerificationOb3CtdlAlignment() {
		assertDoesNotThrow(()->{
			Report report = run(Samples.TCP.VERIFICATION_OB3_CTDL_ALIGNMENT_JSON);
			// missing proof in the TCP and in the embedded OB3 in verifications[0]
			assertInvalid(report);
			assertErrorCount(report, 2);
		});
	}

	@Test
	void testVerificationOrgAndReference() {
		assertDoesNotThrow(()->{
			Report report = run(Samples.TCP.VERIFICATION_ORG_AND_REFERENCE_JSON);
			// missing proof in the TCP; non-VC verifications are not inspected
			assertInvalid(report);
			assertErrorCount(report, 1);
		});
	}

}
