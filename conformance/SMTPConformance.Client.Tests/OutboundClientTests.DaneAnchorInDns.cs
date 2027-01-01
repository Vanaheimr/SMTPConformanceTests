using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// DANE-TA(2) with the trust anchor itself in the TLSA record - Cert(0) Full(0), or its key,
    /// SPKI(1) Full(0) - and a server that does not send it along (RFC 7671 §5.2.2, §5.2.3). RFC 7672
    /// §3.1.2 discourages such records and wants the server to send the anchor all the same; what a
    /// client does when one is there, RFC 7671 says.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region N-14: a trust anchor that is in the DNS alone

        /// <summary>
        /// A message to localhost, whose TLSA record is DANE-TA(2) with <paramref name="InDns"/>; the
        /// server presents <paramref name="Leaf"/>, and with it <paramref name="Chain"/> alone.
        /// </summary>
        private static async Task<(SendResult Result, SmtpServerScript Script, String Explanation)> SendUnderAnchorInDns(X509Certificate2    InDns,
                                                                                                                        X509Certificate2    Leaf,
                                                                                                                        Int32               Selector,
                                                                                                                        Int32               MatchingType,
                                                                                                                        X509Certificate2[]  Chain)
        {

            var script = new SmtpServerScript { Certificate = Leaf, CertificateChain = [ .. Chain.Select(AnchorChain.Public) ] };
            await using var server = ScriptedSmtpServer.Start(script);
            using var zone = new SignedLocalhost();
            zone.Tlsa((UInt16) server.Port, (2, Selector, MatchingType, Association(InDns, Selector, MatchingType)));

            var result = await SendWith(zone.ClientFor(server), Envelope([ "you@outbound.test" ]), server);

            return (result, script, $"{result.Status} {result.ResponseCode} {result.ResponseText}" + Explain(server, zone));

        }


        [TestCase(0, 0, false, false, Category = TestCategories.KnownIssue, TestName = "DANE-TA with the anchor in the DNS: 2 0 0, which the server does not send")]
        [TestCase(0, 0, false, true,  Category = TestCategories.KnownIssue, TestName = "DANE-TA with the anchor in the DNS: 2 0 0, and the server sends an authority under it alone")]
        [TestCase(0, 0, true,  false, TestName = "DANE-TA with the anchor in the DNS: 2 0 0, which the server sends as well")]
        [TestCase(1, 0, true,  false, TestName = "DANE-TA with the anchor in the DNS: 2 1 0, which the server sends as well")]
        [Property("Finding", "N-14")]
        [Description("RFC 7671 §5.2.2: \"Only when the server TLSA record includes a \"DANE-TA(2) Cert(0) Full(0)\" TLSA record containing a full TA certificate is the TA certificate optional in the server's TLS certificate message. This is also the only type of DANE-TA(2) record for which the client MUST be able to verify the server's certificate chain even if the TA certificate appears only in DNS and is absent from the TLS handshake server certificate message\"")]
        public async Task DANE_TA_takes_the_trust_anchor_from_the_record(Int32 Selector, Int32 MatchingType, Boolean SendsAnchor, Boolean Authority)
        {

            var chain   = new AnchorChain();
            var middle  = Authority ? AnchorChain.Issue($"CN=DANE chain authority {Guid.NewGuid():N}", chain.Anchor, Authority: true) : null;
            var leaf    = AnchorChain.Issue("CN=localhost", middle ?? chain.Anchor, DnsNames: [ "localhost" ]);

            Accepted(await SendUnderAnchorInDns(chain.Anchor, leaf, Selector, MatchingType,
                                                [ .. middle is null ? Array.Empty<X509Certificate2>() : [ middle ], .. SendsAnchor ? [ chain.Anchor ] : Array.Empty<X509Certificate2>() ]));

        }


        [Test(Description = "RFC 7671 §5.2.3: \"If none of the server's certificate chain elements match a public key specified in a TLSA record, and at least one \"DANE-TA(2) SPKI(1) Full(0)\" TLSA record is available, it is RECOMMENDED that clients check to see whether or not the topmost certificate in the chain is signed by the provided public key and has not expired, and in that case consider the server authenticated\" - a recommendation")]
        [Property("Finding", "N-14")]
        [Category(TestCategories.KnownIssue)]
        public async Task DANE_TA_takes_the_key_of_the_trust_anchor_from_the_record()
        {

            var chain  = new AnchorChain();
            var leaf   = AnchorChain.Issue("CN=localhost", chain.Anchor, DnsNames: [ "localhost" ]);

            Accepted(await SendUnderAnchorInDns(chain.Anchor, leaf, Selector: 1, MatchingType: 0, Chain: []));

        }


        [TestCase("issuer",  0, 0, TestName = "DANE-TA with the anchor in the DNS refuses: 2 0 0, another authority's certificate")]
        [TestCase("issuer",  1, 0, TestName = "DANE-TA with the anchor in the DNS refuses: 2 1 0, another authority's certificate")]
        [TestCase("name",    0, 0, TestName = "DANE-TA with the anchor in the DNS refuses: 2 0 0, a certificate for another name")]
        [TestCase("name",    1, 0, TestName = "DANE-TA with the anchor in the DNS refuses: 2 1 0, a certificate for another name")]
        [TestCase("expired", 0, 0, TestName = "DANE-TA with the anchor in the DNS refuses: 2 0 0, an expired certificate")]
        [TestCase("expired", 1, 0, TestName = "DANE-TA with the anchor in the DNS refuses: 2 1 0, an expired certificate")]
        [TestCase("digest",  0, 1, TestName = "DANE-TA with the anchor in the DNS refuses: 2 0 1, a digest of an anchor the server does not send")]
        [Property("Finding", "N-14")]
        [Description("A guard: RFC 6698 §2.1.1: \"The target certificate MUST pass PKIX certification path validation\", and RFC 7671 §5.2.2: \"If the TLS server's certificate chain does not contain the TA certificate, DANE clients will be unable to authenticate the server\" - with a digest in the record")]
        public async Task DANE_TA_with_the_anchor_in_the_DNS_refuses(String Why, Int32 Selector, Int32 MatchingType)
        {

            var chain  = new AnchorChain();
            var other  = new AnchorChain();
            var leaf   = AnchorChain.Issue("CN=x",
                                           Why == "issuer" ? other.Anchor : chain.Anchor,
                                           DnsNames:   [ Why == "name" ? "another.test" : "localhost" ],
                                           NotBefore:  DateTimeOffset.UtcNow.AddDays(-10),
                                           NotAfter:   DateTimeOffset.UtcNow.AddDays(Why == "expired" ? -1 : 5));

            Refused(await SendUnderAnchorInDns(chain.Anchor, leaf, Selector, MatchingType, []), Why);

        }

        #endregion

    }

}
