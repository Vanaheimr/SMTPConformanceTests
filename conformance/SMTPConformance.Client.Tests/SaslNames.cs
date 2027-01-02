using System.Text;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// Reads the user name out of what a client sent for AUTH PLAIN (RFC 4616 §2) or AUTH LOGIN.
    /// </summary>
    internal static class SaslNames
    {

        /// <summary>
        /// The name of the first AUTH command, its response on the same line or on the next.
        /// </summary>
        /// <param name="Commands">The lines the client sent.</param>
        public static String? Of(IEnumerable<String> Commands)
        {

            var lines  = Commands.SkipWhile(line => !line.StartsWith("AUTH ", StringComparison.OrdinalIgnoreCase)).Take(2).ToArray();
            if (lines.Length == 0)
                return null;

            var words     = lines[0].Split(' ');
            var response  = Encoding.UTF8.GetString(Convert.FromBase64String(words.Length > 2 ? words[2] : lines.ElementAtOrDefault(1) ?? ""));

            // message = [authzid] NUL authcid NUL passwd
            return words[1].Equals("PLAIN", StringComparison.OrdinalIgnoreCase)
                       ? response.Split('\0').ElementAtOrDefault(1)
                       : response;

        }

    }

}
