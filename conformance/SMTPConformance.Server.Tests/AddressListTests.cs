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


        [TestCase("2001:DB8::25",                              "2001:db8::25",  true)]
        [TestCase("2001:0db8:0000:0000:0000:0000:0000:0025",   "2001:db8::25",  true)]
        [TestCase("2001:db8:0:0::25",                          "2001:db8::25",  true)]
        [TestCase("2001:db8::0.0.0.37",                        "2001:db8::25",  true)]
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

        [TestCase("2001:DB8::25",        "2001:db8::25",  true)]
        [TestCase("2001:db8:0:0::25",    "2001:db8::25",  true)]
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


        #region L-6: the limits of a client with a /64

        private static Boolean IsAllowed(String Limit, String First, String Second)
        {

            using var tracker = new ConnectionTracker(
                                    new RateLimitConfig {
                                        MaxConnectionsPerIp           = Limit == "connections" ?   1 : 100,
                                        MaxConnectionsPerIpPerMinute  = Limit == "connections per minute" ? 1 : 100,
                                        MaxAuthAttemptsPerIpPerHour   = 1,
                                        MaxMessagesPerIpPerHour       = 1
                                    },
                                    new CapturingLogger()
                                );

            var first   = IPAddress.Parse(First);
            var second  = IPAddress.Parse(Second);

            switch (Limit)
            {

                case "connections":
                    tracker.RegisterConnection(first);
                    return tracker.CanConnect(second) == RateLimitResult.Allowed;

                case "connections per minute":
                    tracker.RegisterConnection  (first);
                    tracker.UnregisterConnection(first);
                    return tracker.CanConnect(second) == RateLimitResult.Allowed;

                case "AUTH":
                    tracker.RecordAuthFailure(first);
                    return tracker.CanAttemptAuth(second);

                default:
                    tracker.RecordMessage(first);
                    return tracker.CanSendMessage(second, false);

            }

        }


        [Test]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "L-6")]
        [Description("RFC 4291 §2.5.1: \"For all unicast addresses, except those that start with the binary value 000, Interface IDs are required to be 64 bits long\" - a host has the whole of its /64, and RFC 9099 §2.1.8 speaks of \"using a /64 per host\", whose applications \"can change their IPv6 address within this /64 prefix\". No RFC has limits per client; one that the next address of the same host escapes is none")]
        public void The_next_address_of_a_slash_64_is_the_same_client([Values("connections", "connections per minute", "AUTH", "messages")] String Limit)
        {
            Assert.That(IsAllowed(Limit, "2001:db8:1:2::1", "2001:db8:1:2:a:b:c:d"), Is.False);
        }

        [Test]
        [Property("Finding", "L-6")]
        [Description("Guards: what is no address of the same /64 is another client, and one address is itself")]
        public void The_limits_of_one_client_are_not_those_of_another([Values("connections", "connections per minute", "AUTH", "messages")] String Limit)
        {
            Assert.Multiple(() => {
                Assert.That(IsAllowed(Limit, "2001:db8:1:2::1", "2001:db8:1:3::1"),  Is.True,   "another /64");
                Assert.That(IsAllowed(Limit, "192.0.2.25",      "192.0.2.26"),       Is.True,   "the next IPv4 address");
                Assert.That(IsAllowed(Limit, "2001:db8:1:2::1", "2001:db8:1:2::1"),  Is.False,  "one IPv6 address");
                Assert.That(IsAllowed(Limit, "192.0.2.25",      "192.0.2.25"),       Is.False,  "one IPv4 address");
            });
        }

        #endregion

    }

}
