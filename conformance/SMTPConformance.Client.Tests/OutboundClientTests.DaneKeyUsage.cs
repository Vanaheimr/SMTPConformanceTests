using NUnit.Framework;

using SMTPConformance.Core;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// What a certificate under a DANE-TA(2) trust anchor is for. RFC 6698 §2.1.1 asks for the
    /// certification path validation of PKIX, and RFC 5280 §4.2.1.12: "If the extension is present,
    /// then the certificate MUST only be used for one of the purposes indicated" - a certificate an
    /// authority issued to a client, or to sign code with, makes nobody a mail server.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region Extended key usage under DANE-TA (RFC 5280 §4.2.1.12)

        [TestCase("1.3.6.1.5.5.7.3.2", TestName = "DANE-TA refuses a certificate for TLS clients only",  Category = TestCategories.KnownIssue)]
        [TestCase("1.3.6.1.5.5.7.3.3", TestName = "DANE-TA refuses a certificate for code signing only", Category = TestCategories.KnownIssue)]
        [Property("Finding", "N-13")]
        [Description("RFC 5280 §4.2.1.12: \"If the extension is present, then the certificate MUST only be used for one of the purposes indicated\" - a certificate with the right name, issued by the trust anchor, whose extended key usage does not have id-kp-serverAuth, presented by the server")]
        public async Task DANE_TA_refuses_a_certificate_for_another_purpose(String Purpose)
        {

            var chain = new AnchorChain();
            var leaf  = AnchorChain.Issue($"CN={Expanded}", chain.Anchor, DnsNames: [ Expanded ], Purpose: Purpose);

            Refused(await SendUnderAnchor(chain.Anchor, leaf, chain.Anchor), "the certificate is for another purpose");

        }


        [TestCase(null,            TestName = "DANE-TA accepts a certificate that names no purpose")]
        [TestCase("2.5.29.37.0",   TestName = "DANE-TA accepts a certificate for any purpose")]
        [Property("Finding", "N-13")]
        [Description("RFC 5280 §4.2.1.12: \"Certificate using applications MAY require that the extended key usage extension be present\" - none requires it here; and the special anyExtendedKeyUsage is for a CA that \"does not wish to restrict usages of the key\"; guards for N-13")]
        public async Task DANE_TA_accepts_a_certificate_that_is_not_restricted(String? Purpose)
        {

            var chain = new AnchorChain();
            var leaf  = AnchorChain.Issue($"CN={Expanded}", chain.Anchor, DnsNames: [ Expanded ], Purpose: Purpose);

            Accepted(await SendUnderAnchor(chain.Anchor, leaf, chain.Anchor));

        }

        #endregion

    }

}
