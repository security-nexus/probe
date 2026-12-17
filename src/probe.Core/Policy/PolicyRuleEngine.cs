using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;

namespace probe.Core.Policy
{
    /// <summary>A single precondition: a fact name, a comparison operator, and an expected value.</summary>
    public sealed class PolicyCondition
    {
        public string Fact { get; set; } = string.Empty;
        /// <summary>==, !=, &gt;, &lt;, &gt;=, &lt;=, contains, in.</summary>
        public string Op { get; set; } = "==";
        public JsonElement Value { get; set; }
    }

    /// <summary>A declarative policy rule: a set of preconditions mapped to an inference.</summary>
    public sealed class PolicyRule
    {
        public string Name { get; set; } = string.Empty;
        public string Severity { get; set; } = "Info";
        public string Description { get; set; } = string.Empty;
        public List<PolicyCondition> Conditions { get; set; } = new();
    }

    /// <summary>A rule that matched the collected facts.</summary>
    public sealed class PolicyInference
    {
        public string Name { get; set; } = string.Empty;
        public string Severity { get; set; } = "Info";
        public string Description { get; set; } = string.Empty;

        public override string ToString() => $"[{Severity}] {Name}: {Description}";
    }

    /// <summary>
    /// A declarative policy rule engine: loads rules from JSON and evaluates them against a
    /// dictionary of facts, so new inference signatures can be added without recompiling.
    /// </summary>
    public static class PolicyRuleEngine
    {
        private static readonly JsonSerializerOptions SerializerOptions = new() { PropertyNameCaseInsensitive = true };

        public static List<PolicyRule> LoadRules(string json)
        {
            return JsonSerializer.Deserialize<List<PolicyRule>>(json, SerializerOptions) ?? new List<PolicyRule>();
        }

        /// <summary>Evaluates all rules and returns the inferences whose preconditions hold.</summary>
        public static List<PolicyInference> Evaluate(IReadOnlyDictionary<string, object> facts, IReadOnlyList<PolicyRule> rules)
        {
            var inferences = new List<PolicyInference>();
            foreach (PolicyRule rule in rules)
            {
                if (rule.Conditions.Count == 0)
                {
                    continue;
                }

                bool matches = rule.Conditions.All(c =>
                    facts.TryGetValue(c.Fact, out object? value) && Compare(value, c.Value, c.Op));

                if (matches)
                {
                    inferences.Add(new PolicyInference
                    {
                        Name = rule.Name,
                        Severity = rule.Severity,
                        Description = rule.Description,
                    });
                }
            }

            return inferences;
        }

        private static bool Compare(object? fact, JsonElement expected, string op)
        {
            object? exp = ToClr(expected);
            switch (op)
            {
                case "==": return ValueEquals(fact, exp);
                case "!=": return !ValueEquals(fact, exp);
                case ">": return ToDecimal(fact) > ToDecimal(exp);
                case "<": return ToDecimal(fact) < ToDecimal(exp);
                case ">=": return ToDecimal(fact) >= ToDecimal(exp);
                case "<=": return ToDecimal(fact) <= ToDecimal(exp);
                case "contains": return fact is string fs && exp is string es && fs.Contains(es, StringComparison.OrdinalIgnoreCase);
                case "in": return expected.ValueKind == JsonValueKind.Array && expected.EnumerateArray().Any(e => ValueEquals(fact, ToClr(e)));
                default: return false;
            }
        }

        private static object? ToClr(JsonElement e)
        {
            return e.ValueKind switch
            {
                JsonValueKind.Number when e.TryGetInt32(out int i) => i,
                JsonValueKind.Number => e.GetInt64(),
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                JsonValueKind.String => e.GetString(),
                _ => null,
            };
        }

        private static bool ValueEquals(object? a, object? b)
        {
            if (a is null || b is null)
            {
                return a is null && b is null;
            }

            if (IsNumeric(a) && IsNumeric(b))
            {
                return ToDecimal(a) == ToDecimal(b);
            }

            return a.Equals(b);
        }

        private static bool IsNumeric(object? o) => o is byte or short or int or long or float or double or decimal;

        private static decimal ToDecimal(object? o) => Convert.ToDecimal(o);
    }
}
