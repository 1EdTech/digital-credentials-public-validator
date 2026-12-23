package org.oneedtech.inspect.tcp.vc;

import org.oneedtech.inspect.test.Sample;

public class Samples {
	public static final class TCP {
        public final static Sample UC8_PORTABILITY_JSON = new Sample("tcp/uc8-vc-portability.json", true);
        public final static Sample UC9_EXCHANGING_JSON = new Sample("tcp/uc9-vc-exchanging.json", true);
        public final static Sample UC10_APPLYING_JSON = new Sample("tcp/uc10-vc-applying.json", true);
        public final static Sample JOB_EMBEDDED_JSON = new Sample("tcp/tcp-v2-job-embedded.json", true);
        public final static Sample JOB_EMBEDDED_JDX_JSON = new Sample("tcp/tcp-v2-job-embedded-jdx.json", true);
        public final static Sample OTHER_SECTIONS_JSON = new Sample("tcp/tcp-v2-othersections.json", true);
        public final static Sample SIGNED_OB3_JSON = new Sample("tcp/tcp-v2-signed-ob3.json", true);
        public final static Sample VERIFICATION_CLR2_JSON = new Sample("tcp/verification-clr2.json", true);
        public final static Sample VERIFICATION_ENVELOPED_JWT_JSON = new Sample("tcp/verification-enveloped-jwt.json", true);
        public final static Sample VERIFICATION_OB3_CTDL_ALIGNMENT_JSON = new Sample("tcp/verification-ob3-ctdl-alignment.json", true);
        public final static Sample VERIFICATION_ORG_AND_REFERENCE_JSON = new Sample("tcp/verification-org-and-reference.json", true);
    }
}
