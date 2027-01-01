using NUnit.Framework;

using SMTPConformance.Core;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

namespace SMTPConformance.MessageFormat.Tests
{

    /// <summary>
    /// RFC 5322 §4.4: obs-angle-addr = [CFWS] "&lt;" obs-route addr-spec "&gt;" [CFWS], obs-route = obs-domain-list
    /// ":" - a route an address was once sent along, and white space or a comment behind its colon, since
    /// addr-spec begins with [CFWS].
    /// </summary>
    [TestFixture]
    public sealed class AddressRouteSpacingTests
    {

        #region E-88: white space behind the route

        public static IEnumerable<TestCaseData> Routes()
        {

            static TestCaseData Case(String Value, Boolean Open = true)
            {
                var test = new TestCaseData(Value).SetName($"The address behind a route is the addr-spec alone: {Value}{(Open ? "" : " (a guard for E-88)")}").
                                                   SetProperty("Finding", "E-88");
                return Open ? test.SetCategory(TestCategories.KnownIssue) : test;
            }

            yield return Case("Mary Smith <@two.example.com: mary@example.net>");
            yield return Case("<@one.example.com, @two.example.com: mary@example.net>");
            yield return Case("Mary Smith <@two.example.com:(behind the route) mary@example.net>");

            yield return Case("Mary Smith <@two.example.com:mary@example.net>",                  Open: false);
            yield return Case("Mary Smith <@machine.tld:mary@example.net>, , jdoe@test.example", Open: false);
            yield return Case("Mary Smith < mary@example.net >",                                 Open: false);

        }

        [TestCaseSource(nameof(Routes))]
        [Description("RFC 5322 §4.4: obs-angle-addr = [CFWS] \"<\" obs-route addr-spec \">\" [CFWS], obs-route = obs-domain-list \":\"; §3.4.1: local-part = dot-atom / quoted-string / obs-local-part, §3.2.3: dot-atom = [CFWS] dot-atom-text [CFWS]; §4.4: \"When interpreting addresses, the route portion SHOULD be ignored\" - the address is what is left, without the white space")]
        public void The_address_behind_a_route_is_the_addr_spec_alone(String Value)
        {

            Assert.That(MailboxAddress.ParseList(Value)[0].Address, Is.EqualTo("mary@example.net"));

        }

        #endregion

    }

}
