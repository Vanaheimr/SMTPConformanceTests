using System.Text;
using System.Text.RegularExpressions;

using NUnit.Framework;

using SMTPConformance.Core;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// What the receiver's Authentication-Results field says of the identities it checked, read
    /// with the grammar of RFC 8601 §2.2: every propspec a ptype "." property "=" pvalue, and every
    /// pvalue a value of RFC 2045 §5.1 - a token or a quoted-string - or a domain-name of RFC 6376
    /// §3.5, with a local-part and "@" in front or not.
    /// </summary>
    public sealed partial class MessageAuthenticationTests
    {

        #region The grammar of RFC 8601 §2.2

        // RFC 2045 §5.1: token := 1*<any (US-ASCII) CHAR except SPACE, CTLs, or tspecials>.
        private static readonly Regex Token      = new (@"^[!#$%&'*+\-.0-9A-Z^_`a-z{|}~]+$");

        // RFC 6376 §3.5: domain-name = sub-domain 1*("." sub-domain), "excluding address-literal";
        // sub-domain of RFC 5321, in U-labels too (RFC 8601 §2.7.1: "in an EAI-formatted message,
        // the values of the "d" and "i" properties can be expressed in UTF-8").
        private static readonly Regex DomainName = new (@"^[\p{L}\p{N}](?:[\p{L}\p{N}-]*[\p{L}\p{N}])?(?:\.[\p{L}\p{N}](?:[\p{L}\p{N}-]*[\p{L}\p{N}])?)+$");

        // A local-part as a dot-atom (RFC 5322 §3.4.1), before the "@" of a pvalue.
        private static readonly Regex LocalPart  = new (@"^[\p{L}\p{N}!#$%&'*+\-/=?^_`{|}~]+(?:\.[\p{L}\p{N}!#$%&'*+\-/=?^_`{|}~]+)*$");

        private static readonly Regex Keyword    = new (@"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$");

        /// <summary>
        /// One lexical item of an Authentication-Results value: a word (a run of characters that
        /// are no white space, no ";", "=", "(", ")" or DQUOTE), a quoted-string, or one of ";"
        /// and "=". Comments are CFWS and dropped.
        /// </summary>
        private sealed record Lexeme(String Text, Boolean Quoted);

        /// <summary>
        /// The lexemes of an Authentication-Results value, or what keeps it from being read: a
        /// comment or a quoted-string that does not end, a ")" without its "(".
        /// </summary>
        private static (List<Lexeme> Lexemes, String? Error) Lex(String Value)
        {

            var lexemes = new List<Lexeme>();
            var i       = 0;

            while (i < Value.Length)
            {

                var c = Value[i];

                if (c is ' ' or '\t' or '\r' or '\n')
                    i++;

                else if (c == '(')
                {
                    var depth = 0;
                    do
                    {
                        if (Value[i] == '\\')        i++;
                        else if (Value[i] == '(')    depth++;
                        else if (Value[i] == ')')    depth--;
                        i++;
                    }
                    while (depth > 0 && i < Value.Length);
                    if (depth > 0)
                        return (lexemes, $"a comment that does not end: {Value[Value.LastIndexOf('(')..]}");
                }

                else if (c == ')')
                    return (lexemes, $"a \")\" without its \"(\" at {i}");

                else if (c == '"')
                {
                    var text = new StringBuilder();
                    i++;
                    while (i < Value.Length && Value[i] != '"')
                    {
                        if (Value[i] == '\\' && i + 1 < Value.Length) i++;
                        text.Append(Value[i++]);
                    }
                    if (i >= Value.Length)
                        return (lexemes, $"a quoted-string that does not end: {Value[Value.LastIndexOf('"')..]}");
                    i++;
                    lexemes.Add(new (text.ToString(), true));
                }

                else if (c is ';' or '=')
                {
                    lexemes.Add(new (c.ToString(), false));
                    i++;
                }

                else
                {
                    var start = i;
                    while (i < Value.Length && Value[i] is not (' ' or '\t' or '\r' or '\n' or ';' or '=' or '(' or ')' or '"'))
                        i++;
                    lexemes.Add(new (Value[start..i], false));
                }

            }

            return (lexemes, null);

        }

        /// <summary>
        /// Whether a pvalue is one of RFC 8601 §2.2: pvalue = [CFWS] ( value / [ [ local-part ]
        /// "@" ] domain-name ) [CFWS], value = token / quoted-string.
        /// </summary>
        private static Boolean IsPvalue(Lexeme Pvalue)
        {

            if (Pvalue.Quoted || Token.IsMatch(Pvalue.Text) || DomainName.IsMatch(Pvalue.Text))
                return true;

            var at = Pvalue.Text.LastIndexOf('@');

            return at >= 0 &&
                   DomainName.IsMatch(Pvalue.Text[(at + 1)..]) &&
                   (at == 0 || LocalPart.IsMatch(Pvalue.Text[..at]));

        }

        /// <summary>
        /// What keeps an Authentication-Results value from being one of RFC 8601 §2.2, or null:
        /// authserv-id [ CFWS authres-version ] ( no-result / 1*resinfo ), resinfo = [CFWS] ";"
        /// methodspec [ CFWS reasonspec ] [ CFWS 1*propspec ], methodspec = [CFWS] method [CFWS]
        /// "=" [CFWS] result, propspec = ptype [CFWS] "." [CFWS] property [CFWS] "=" pvalue.
        /// </summary>
        private static String? GrammarError(String Value)
        {

            var (lexemes, error) = Lex(Value);
            if (error is not null)
                return error;

            var i = 0;
            Lexeme? Next() => i < lexemes.Count ? lexemes[i] : null;

            // authserv-id [ CFWS authres-version ]
            if (Next() is not { Quoted: false } id || id.Text is ";" or "=")
                return "no authserv-id";
            i++;
            if (Next() is { Quoted: false } version && Regex.IsMatch(version.Text, @"^\d+$"))
                i++;

            // no-result = [CFWS] ";" [CFWS] "none"
            if (lexemes.Count == i + 2 && lexemes[i].Text == ";" && lexemes[i + 1].Text.Equals("none", StringComparison.OrdinalIgnoreCase))
                return null;

            if (Next() is null)
                return "no resinfo";

            while (Next() is { } semicolon)
            {

                if (semicolon.Text != ";" || semicolon.Quoted)
                    return $"\"{semicolon.Text}\" where a resinfo begins with \";\"";
                i++;

                // methodspec: method [ "/" version ] "=" result
                if (Next() is not { Quoted: false } method || !Regex.IsMatch(method.Text, @"^[A-Za-z0-9-]+(?:/\d+)?$"))
                    return $"no method after \";\": {Next()?.Text}";
                i++;
                if (Next()?.Text != "=")
                    return $"no \"=\" after the method {method.Text}";
                i++;
                if (Next() is not { Quoted: false } result || !Keyword.IsMatch(result.Text))
                    return $"no result for the method {method.Text}";
                i++;

                // [ reasonspec ] *propspec
                while (Next() is { Quoted: false } name && name.Text != ";")
                {

                    var isReason   = name.Text.Equals("reason", StringComparison.OrdinalIgnoreCase);
                    var isPropspec = Regex.IsMatch(name.Text, @"^[A-Za-z0-9-]+\.[A-Za-z0-9-]+$");

                    if (!isReason && !isPropspec)
                        return $"\"{name.Text}\" after {method.Text}={result.Text}, where a propspec - ptype \".\" property \"=\" pvalue - or the next \";\" belongs";
                    i++;

                    if (Next()?.Text != "=" || Next()!.Quoted)
                        return $"no \"=\" after {name.Text}";
                    i++;

                    if (Next() is not { } pvalue || (!pvalue.Quoted && pvalue.Text is ";" or "="))
                        return $"no value for {name.Text}";
                    if (!(isReason ? pvalue.Quoted || Token.IsMatch(pvalue.Text) : IsPvalue(pvalue)))
                        return $"{name.Text}={pvalue.Text} - \"{pvalue.Text}\" is no pvalue: no token, no quoted-string, no domain-name";
                    i++;

                }

                if (Next() is { Quoted: true } stray)
                    return $"a quoted-string \"{stray.Text}\" where a propspec belongs";

            }

            return null;

        }

        #endregion


        #region The parser itself

        [TestCase("mx.hermod.test; none",                                                                                 null)]
        [TestCase("mx.hermod.test 1; spf=pass smtp.mailfrom=client.example",                                               null)]
        [TestCase("mx.hermod.test; spf=pass smtp.mailfrom=alice@client.example; dkim=pass header.d=bücher.test",            null)]
        [TestCase("mx.hermod.test; dmarc=fail header.from=bank.example (p=reject); arc=none",                              null)]
        [TestCase("mx.hermod.test; spf=none smtp.mailfrom=\"[127.0.0.1]\"",                                                null)]
        [TestCase("mx.hermod.test; spf=none smtp.mailfrom=[127.0.0.1]",                                                    "is no pvalue")]
        [TestCase("mx.hermod.test; dkim=permerror header.d=evil.example dkim=pass header.d=bank.example",                  "where a propspec")]
        [TestCase("mx.hermod.test; dkim=permerror header.d=evil.example(",                                                 "a comment that does not end")]
        [TestCase("mx.hermod.test; dkim=permerror header.d=evil.example\"",                                                "a quoted-string that does not end")]
        [Description("A guard for the tests below: the grammar of RFC 8601 §2.2, as this file reads it, takes what it should and refuses what it should")]
        public void The_grammar_of_RFC_8601_reads_what_it_should(String Value, String? Error)
        {
            if (Error is null)
                Assert.That(GrammarError(Value), Is.Null);
            else
                Assert.That(GrammarError(Value), Does.Contain(Error));
        }

        #endregion


        #region S-66: an address literal as a pvalue

        [Test(Description = "RFC 8601 §2.2: pvalue = [CFWS] ( value / [ [ local-part ] \"@\" ] domain-name ) [CFWS] - value \"as defined in Section 5.1 of [MIME]\", token / quoted-string, whose tspecials \"[\" and \"]\" \"Must be in quoted-string\"; domain-name of RFC 6376 §3.5 \"excluding address-literal\" - a reverse-path of an address literal is named by a pvalue of that grammar, or not at all")]
        [Property("Finding", "S-66")]
        public async Task An_address_literal_in_the_reverse_path_is_no_bare_pvalue()
        {

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("client.example", "news@[127.0.0.1]",
                                                             Message("From: <news@client.example>\r\n", marker), marker);
            var results = AuthenticationResults(stored);

            Assert.Multiple(() => {
                Assert.That(final?.Code,           Is.EqualTo(250), explanation);
                Assert.That(results,               Is.Not.Empty,    "an Authentication-Results field");
                Assert.That(GrammarError(results), Is.Null,         results);
            });

        }


        [Test(Description = "RFC 8601 §2.2: a pvalue is a token, a quoted-string or a domain-name \"excluding address-literal\" (RFC 6376 §3.5); RFC 7489 §11.1: header.from is \"the domain portion of the RFC5322.From field\" - an author at an address literal is named by a pvalue of that grammar, or not at all")]
        [Property("Finding", "S-66")]
        public async Task An_address_literal_in_From_is_no_bare_pvalue()
        {

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("client.example", "news@client.example",
                                                             Message("From: <ceo@[127.0.0.1]>\r\n", marker), marker);
            var results = AuthenticationResults(stored);

            Assert.Multiple(() => {
                Assert.That(final?.Code,           Is.EqualTo(250), explanation);
                Assert.That(results,               Is.Not.Empty,    "an Authentication-Results field");
                Assert.That(GrammarError(results), Is.Null,         results);
            });

        }


        [Test(Description = "RFC 8601 §2.2 (a guard): the Authentication-Results field of a message with an SPF pass, an aligned DKIM signature and a DMARC policy - and its comment - is one of the grammar")]
        [Property("Finding", "S-66")]
        public async Task The_Authentication_Results_of_a_signed_message_fit_the_grammar()
        {

            Publish("grammar.author.test", Spf: "v=spf1 ip4:127.0.0.1 -all", Dmarc: "v=DMARC1; p=reject");
            using var key = KeyFor("grammar.author.test");

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("mx.grammar.author.test", "news@grammar.author.test",
                                                             key.Sign(Message("From: <news@grammar.author.test>\r\n", marker)), marker);
            var results = AuthenticationResults(stored);

            Assert.Multiple(() => {
                Assert.That(final?.Code,                                    Is.EqualTo(250), explanation);
                Assert.That(Says(results, "dkim=pass"),                      Is.True,         results);
                Assert.That(Says(results, "header.d=grammar.author.test"),   Is.True,         results);
                Assert.That(Says(results, "smtp.mailfrom=grammar.author.test"), Is.True,      results);
                Assert.That(GrammarError(results),                          Is.Null,         results);
            });

        }

        #endregion


        #region S-67: a d= that is no domain-name, as header.d

        /// <summary>
        /// A DKIM-Signature with the given d=, that does not verify: no key, a b= of nothing.
        /// </summary>
        private static String SignatureOf(String D)

            => $"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d={D}; s=sel; h=from:to:subject;\r\n" +
               "\tbh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=AAAA\r\n";


        [TestCase("evil.example dkim=pass header.d=bank.example", TestName = "A d= with a second result in it writes no dkim=pass into Authentication-Results")]
        [TestCase("evil.example(",                                TestName = "A d= with a parenthesis in it does not open a comment in Authentication-Results")]
        [TestCase("evil.example\"",                               TestName = "A d= with a DQUOTE in it does not open a quoted-string in Authentication-Results")]
        [Property("Finding", "S-67")]
        [Description("RFC 6376 §3.5: sig-d-tag = %x64 [FWS] \"=\" [FWS] domain-name, and §6.1.1: \"any inconsistency or unexpected values MUST cause the header field to be completely ignored\"; RFC 8601 §2.7.1: header.d \"refers to the content of the \"d\" (signing domain) tag\", and §2.2: a pvalue is a token, a quoted-string or a domain-name - a d= that is no domain-name is not written into the field as it is, where it ends the propspec and begins a result of the signer's choosing")]
        public async Task A_d_tag_that_is_no_domain_name_stays_out_of_the_grammar(String D)
        {

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("client.example", "news@client.example",
                                                             SignatureOf(D) + Message("From: <ceo@bank.example>\r\n", marker), marker);
            var results = AuthenticationResults(stored);

            Assert.Multiple(() => {
                Assert.That(final?.Code,                Is.EqualTo(250), explanation);
                Assert.That(results,                    Is.Not.Empty,    "an Authentication-Results field");
                Assert.That(GrammarError(results),      Is.Null,         results);
                Assert.That(Says(results, "dkim=pass"), Is.False,        results);
            });

        }


        [Test(Description = "RFC 8601 §2.7.1 (a guard): header.d \"refers to the content of the \"d\" (signing domain) tag\" - a signature of a d= that is a domain-name, which does not verify, is still named by it")]
        [Property("Finding", "S-67")]
        public async Task A_signature_that_does_not_verify_is_named_by_its_signing_domain()
        {

            var marker = Marker();
            var (final, stored, explanation) = await Deliver("client.example", "news@client.example",
                                                             SignatureOf("evil.example") + Message("From: <ceo@bank.example>\r\n", marker), marker);
            var results = AuthenticationResults(stored);

            Assert.Multiple(() => {
                Assert.That(final?.Code,                          Is.EqualTo(250), explanation);
                Assert.That(Says(results, "dkim=pass"),            Is.False,        results);
                Assert.That(Says(results, "header.d=evil.example"), Is.True,         results);
                Assert.That(GrammarError(results),                Is.Null,         results);
            });

        }

        #endregion

    }

}
