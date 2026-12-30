using System.Collections.Concurrent;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// What the TLS report says of a session under DANE (RFC 8460 §4.3.2.1): a secure TLSA RRset none
    /// of whose records is usable. The smart host "localhost" is the next hop, its zone signed by a
    /// key of the test's.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region Setup

        /// <summary>
        /// One message to the smart host "localhost" under DANE, with the TLSA record of the given
        /// usage for the server's certificate - or for another one - and the TLS-RPT events of the session.
        /// </summary>
        private static async Task<(SendResult Result, IReadOnlyList<TlsRptEvent> Events, String Explanation)> SendUnderDane(TLSA_CertificateUsage  Usage,
                                                                                                                         Boolean                OfTheServersCertificate = true)
        {

            var certificate = TestCertificate.CreateServerCertificate("localhost");
            var script      = new SmtpServerScript { Certificate = certificate };
            await using var server = ScriptedSmtpServer.Start(script);
            using var zone  = new SignedLocalhost();
            zone.Tlsa(server.Port, Usage, OfTheServersCertificate ? certificate : TestCertificate.CreateServerCertificate("another.test"));

            var events = new ConcurrentQueue<TlsRptEvent>();
            var client = new SMTPOutboundClient(new SmtpOutboundConfig {
                                                    LocalHostname       = "relay.hermod.test",
                                                    SmartHost           = "localhost",
                                                    SmartHostPort       = org.GraphDefined.Vanaheimr.Hermod.IPPort.Parse(server.Port),
                                                    ConnectTimeoutMs    = 3_000,
                                                    ReadTimeoutMs       = 30_000,
                                                    WriteTimeoutMs      = 3_000,
                                                    EnableDane          = true,
                                                    DnssecTrustAnchors  = [ zone.Key.DelegationSigner() ]
                                                },
                                                null, zone.Dns, zone.Log, events.Enqueue);

            var result = await SendWith(client, Envelope([ "you@outbound.test" ]), server);

            return (result, [ .. events ], $"{result.Status} {result.ResponseCode} {result.ResponseText}\nevents: {String.Join(", ", events)}\n--- client log ---\n{zone.Log}");

        }

        #endregion


        #region T-11: a secure TLSA RRset none of whose records is usable

        // RFC 8460 §4.3.2.1: "tlsa-invalid: This indicates a validation error in the TLSA record
        // associated with a DANE policy. None of the records in the RRset were found to be valid."
        // RFC 7672 §2.2: TLSA records of a usage DANE for SMTP does not have - PKIX-TA(0) and
        // PKIX-EE(1) (§3.1.3) - are unusable; with none usable the client delivers over TLS, not
        // authenticated. The domain's DANE policy did not hold: the report says so, under
        // policy-type "tlsa".

        [TestCase(TLSA_CertificateUsage.PKIX_TA, TestName = "A secure TLSA RRset with no usable record is reported as tlsa-invalid: PKIX-TA(0)")]
        [TestCase(TLSA_CertificateUsage.PKIX_EE, TestName = "A secure TLSA RRset with no usable record is reported as tlsa-invalid: PKIX-EE(1)")]
        [Property("Finding", "T-11")]
        [Description("RFC 8460 §4.3.2.1: \"tlsa-invalid: This indicates a validation error in the TLSA record associated with a DANE policy. None of the records in the RRset were found to be valid.\" - RFC 7672 §3.1.3: PKIX-TA(0) and PKIX-EE(1) are not for SMTP; the message goes over TLS, unauthenticated, and the session is a tlsa-invalid failure under policy-type tlsa")]
        public async Task A_secure_TLSA_RRset_with_no_usable_record_is_reported_as_tlsa_invalid(TLSA_CertificateUsage Usage)
        {

            var (result, events, explanation) = await SendUnderDane(Usage);

            Assume.That(result.Status, Is.EqualTo(SendStatus.Success), explanation);

            Assert.That(events.Select(e => (e.PolicyType, e.Success, e.FailureType)),
                        Is.EqualTo(new[] { (TlsRptPolicyType.Tlsa, false, (String?) "tlsa-invalid") }),
                        explanation);

        }


        [Test(Description = "RFC 8460 §4.3.2.1, RFC 7672 §3.1.1 (a guard): a DANE-EE(3) record of the server's certificate holds - a successful session under policy-type tlsa")]
        [Property("Finding", "T-11")]
        public async Task A_usable_TLSA_record_that_holds_is_reported_as_a_success_under_tlsa()
        {

            var (result, events, explanation) = await SendUnderDane(TLSA_CertificateUsage.DANE_EE);

            Assume.That(result.Status, Is.EqualTo(SendStatus.Success), explanation);

            Assert.That(events.Select(e => (e.PolicyType, e.Success, e.FailureType)),
                        Is.EqualTo(new[] { (TlsRptPolicyType.Tlsa, true, (String?) null) }),
                        explanation);

        }


        [Test(Description = "RFC 8460 §4.3 (a guard): a DANE-EE(3) record of another certificate - a failure under policy-type tlsa, the message not delivered")]
        [Property("Finding", "T-11")]
        public async Task A_usable_TLSA_record_that_does_not_hold_is_reported_as_a_failure_under_tlsa()
        {

            var (result, events, explanation) = await SendUnderDane(TLSA_CertificateUsage.DANE_EE, OfTheServersCertificate: false);

            Assert.Multiple(() => {
                Assert.That(result.Status,                                Is.Not.EqualTo(SendStatus.Success),                    explanation);
                Assert.That(events.Select(e => (e.PolicyType, e.Success)), Is.EqualTo(new[] { (TlsRptPolicyType.Tlsa, false) }), explanation);
            });

        }

        #endregion

    }

}
