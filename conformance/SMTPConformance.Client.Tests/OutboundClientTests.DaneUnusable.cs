using System.Net.Security;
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
    /// RFC 7672 §2.2: a secure TLSA RRset without a usable record needs TLS and asks for no
    /// authentication - and takes none away that something else asks for: credentials for a smart
    /// host, or an enforced MTA-STS policy.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region P-9, M-14: unusable TLSA records, and who still wants a certificate

        private const String RFC7672_2_2_Unusable = "RFC 7672 §2.2: with a \"secure\" non-empty TLSA RRset where all the records are unusable, \"Any connection to the MTA MUST be made via TLS, but authentication is not required\"";

        /// <summary>
        /// The relay's client for the scripted next hop as its smart host "localhost", whose TLSA record
        /// is signed and has a usage SMTP does not use (RFC 7672 §3.1.3) - or by a relay that does not ask
        /// for one: this zone has no proof that there is none.
        /// </summary>
        private static SMTPOutboundClient BesideUnusableTlsa(SignedLocalhost      Zone,
                                                             ScriptedSmtpServer   Server,
                                                             Boolean              WithTlsa,
                                                             Boolean              WithCredentials,
                                                             MtaStsPolicyHost?    Policy)
        {

            if (WithTlsa)
                Zone.Tlsa(Server.Port, TLSA_CertificateUsage.PKIX_EE, TestCertificate.CreateServerCertificate("whatever.test"));

            if (Policy is not null)
                MtaStsPolicyHost.Announce(Zone.Dns, "localhost", "v=STSv1; id=20270102;");

            return new SMTPOutboundClient(ConfigFor(Server, ReadTimeoutMs: 30_000) with {
                                              SmartHost                   = "localhost",
                                              SmartHostUsername           = WithCredentials ? "relay-user"   : null,
                                              SmartHostPassword           = WithCredentials ? "relay-secret" : null,
                                              RemoteCertificateValidator  = OwnCaNameChecked,
                                              MtaStsHttpHandler           = Policy,
                                              EnableDane                  = WithTlsa,
                                              DnssecTrustAnchors          = [ Zone.Key.DelegationSigner() ]
                                          },
                                          null, Zone.Dns, Zone.Log);

        }


        [TestCase("elsewhere.test",  true,   false,  Category = TestCategories.KnownIssue)]
        [TestCase("elsewhere.test",  false,  false)]
        [TestCase("localhost",       true,   true)]
        [TestCase("localhost",       false,  true)]
        [Property("Finding", "P-9")]
        [Description(RFC7672_2_2_Unusable + " - by DANE. RFC 4616 §5: PLAIN \"should not be used without adequate external data security protection\" - the relay's password goes to a smart host whose certificate is valid for its name, whether it has such a TLSA record or not")]
        public async Task Credentials_go_to_a_smart_host_with_a_valid_certificate_only(String CertificateFor, Boolean UnusableTlsa, Boolean SignedIn)
        {

            var script = new SmtpServerScript { Certificate = CertificateNamed(CertificateFor, CertificateFor), AuthMechanisms = [ "PLAIN" ] };
            await using var server = ScriptedSmtpServer.Start(script);
            using var zone         = new SignedLocalhost();

            var result = await SendWith(BesideUnusableTlsa(zone, server, UnusableTlsa, WithCredentials: true, Policy: null), Envelope([ "you@outbound.test" ]), server);

            Assert.Multiple(() => {
                Assert.That(AuthCommands(script).Count,  Is.EqualTo(SignedIn ? 1 : 0),                                      $"the credentials{Explain(server)}\n--- client log ---\n{zone.Log}");
                Assert.That(result.Status,               Is.EqualTo(SignedIn ? SendStatus.Success : SendStatus.TempFail),   $"{result.ResponseCode} {result.ResponseText}{Explain(server)}\n--- client log ---\n{zone.Log}");
            });

        }


        [TestCase("elsewhere.test",  "enforce",  true,   false,  Category = TestCategories.KnownIssue)]
        [TestCase("elsewhere.test",  "enforce",  false,  false)]
        [TestCase("elsewhere.test",  "none",     true,   true)]
        [TestCase("localhost",       "enforce",  true,   true)]
        [Property("Finding", "M-14")]
        [Description(RFC7672_2_2_Unusable + " - by DANE. RFC 8461 §5: under \"enforce\", \"Sending MTAs MUST NOT deliver the message to hosts that fail MX matching or certificate validation or that do not support STARTTLS\"; §2 has MTA-STS not override a failing DANE validation, and here none has failed")]
        public async Task An_enforced_policy_holds_beside_unusable_TLSA_records(String CertificateFor, String Mode, Boolean UnusableTlsa, Boolean Delivered)
        {

            var script = new SmtpServerScript { Certificate = CertificateNamed(CertificateFor, CertificateFor) };
            await using var server = ScriptedSmtpServer.Start(script);
            using var zone         = new SignedLocalhost();

            var policy = new MtaStsPolicyHost("localhost") { Policy = $"version: STSv1\r\nmode: {Mode}\r\nmx: localhost\r\nmax_age: 604800\r\n" };
            var result = await SendWith(BesideUnusableTlsa(zone, server, UnusableTlsa, WithCredentials: false, Policy: policy), Envelope([ "you@outbound.test" ]), server);

            Assert.That(result.Status, Is.EqualTo(Delivered ? SendStatus.Success : SendStatus.TempFail),
                        $"{result.ResponseCode} {result.ResponseText}{Explain(server)}\n--- client log ---\n{zone.Log}");

        }

        #endregion

    }

}
