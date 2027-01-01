using System.Net;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// The addresses an operator writes into the limits of the server: an IPv6 address has many
    /// texts, and every one of them is that address.
    /// </summary>
    [TestFixture]
    public sealed class AddressListTests
    {

        private const String RFC5952 = "RFC 5952, Abstract: \"all implementations must accept and be able to handle any legitimate RFC 4291 format\"; RFC 4291 §2.2: upper and lower case, leading zeros and \"::\" are forms of one address";

        private static ConnectionTracker TrackerWith(String Address, Boolean Blocked)

            => new (new RateLimitConfig {
                        BlacklistedIps                = Blocked ? [ Address ] : [],
                        WhitelistedIps                = Blocked ? [] : [ Address ],
                        MaxConnectionsPerIp           = 0,
                        MaxAuthAttemptsPerIpPerHour   = 0,
                        MaxMessagesPerIpPerHour       = 0
                    },
                    new CapturingLogger());


        [TestCase("2001:DB8::25",                              "2001:db8::25",  true,   Category = TestCategories.KnownIssue)]
        [TestCase("2001:0db8:0000:0000:0000:0000:0000:0025",   "2001:db8::25",  true,   Category = TestCategories.KnownIssue)]
        [TestCase("2001:db8:0:0::25",                          "2001:db8::25",  true,   Category = TestCategories.KnownIssue)]
        [TestCase("2001:db8::0.0.0.37",                        "2001:db8::25",  true,   Category = TestCategories.KnownIssue)]
        [TestCase("2001:db8::25",                              "2001:db8::25",  true)]
        [TestCase("2001:db8::25",                              "2001:db8::26",  false)]
        [TestCase("192.0.2.25",                                "192.0.2.25",    true)]
        [TestCase("192.0.2.25",                                "192.0.2.26",    false)]
        [Description(RFC5952 + " - a client the operator blocks is blocked in whatever form its address was written")]
        [Property("Finding", "L-5")]
        public void A_blocked_address_is_blocked_in_every_form_of_it(String Listed, String Client, Boolean Blocked)
        {

            using var tracker = TrackerWith(Listed, Blocked: true);

            Assert.That(tracker.CanConnect(IPAddress.Parse(Client)) == RateLimitResult.Blacklisted, Is.EqualTo(Blocked));

        }

        [TestCase("2001:DB8::25",        "2001:db8::25",  true,   Category = TestCategories.KnownIssue)]
        [TestCase("2001:db8:0:0::25",    "2001:db8::25",  true,   Category = TestCategories.KnownIssue)]
        [TestCase("2001:db8::25",        "2001:db8::25",  true)]
        [TestCase("2001:db8::25",        "2001:db8::26",  false)]
        [TestCase("192.0.2.25",          "192.0.2.25",    true)]
        [Description(RFC5952 + " - a client the operator exempts from the limits is exempt from each of them")]
        [Property("Finding", "L-5")]
        public void An_exempted_address_is_exempted_in_every_form_of_it(String Listed, String Client, Boolean Exempted)
        {

            using var tracker = TrackerWith(Listed, Blocked: false);
            var       client  = IPAddress.Parse(Client);

            Assert.Multiple(() => {
                Assert.That(tracker.CanConnect    (client) == RateLimitResult.Allowed,  Is.EqualTo(Exempted),  "connections");
                Assert.That(tracker.CanAttemptAuth(client),                             Is.EqualTo(Exempted),  "AUTH");
                Assert.That(tracker.CanSendMessage(client, false),                      Is.EqualTo(Exempted),  "messages");
            });

        }

    }

}
