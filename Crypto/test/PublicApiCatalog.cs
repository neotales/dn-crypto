using System.Reflection;
using System.Text;

namespace Neotales.Crypto.Tests
{

    /// <summary>
    /// Captures a stable, reflection-only public surface for compatibility review.
    /// </summary>
    internal static class PublicApiCatalog
    {
        public static string Capture(Assembly assembly)
        {
            var builder = new StringBuilder();
            var types = assembly.GetExportedTypes()
                .OrderBy(static type => type.FullName, StringComparer.Ordinal);

            foreach (var type in types)
            {
                builder.AppendLine(DescribeType(type));
                var members = type.GetMembers(
                        BindingFlags.Public
                        | BindingFlags.Instance
                        | BindingFlags.Static
                        | BindingFlags.DeclaredOnly)
                    .Where(static member => member.MemberType != MemberTypes.NestedType)
                    .Select(DescribeMember)
                    .Distinct(StringComparer.Ordinal)
                    .OrderBy(static line => line, StringComparer.Ordinal);

                foreach (var member in members)
                {
                    builder.Append("  ");
                    builder.AppendLine(member);
                }
            }

            return builder.ToString();
        }

        private static string DescribeType(Type type)
        {
            if (type.IsEnum)
            {
                return "enum " + type.FullName;
            }

            if (type.IsInterface)
            {
                return "interface " + type.FullName;
            }

            if (type.IsValueType)
            {
                return "struct " + type.FullName;
            }

            return "class " + type.FullName;
        }

        private static string DescribeMember(MemberInfo member)
        {
            return member switch
            {
                ConstructorInfo constructor => DescribeMethod(".ctor", constructor),
                MethodInfo method => DescribeMethod(method.Name, method),
                PropertyInfo property => "P:" + property.Name,
                FieldInfo field => "F:" + field.Name,
                EventInfo @event => "E:" + @event.Name,
                _ => member.MemberType + ":" + member.Name,
            };
        }

        private static string DescribeMethod(string name, MethodBase method)
        {
            var parameters = method.GetParameters()
                .Select(static parameter => FormatType(parameter.ParameterType));
            return "M:" + name + "(" + string.Join(",", parameters) + ")";
        }

        private static string FormatType(Type type)
        {
            if (type.IsByRef)
            {
                return FormatType(type.GetElementType()!) + "&";
            }

            if (type.IsArray)
            {
                return FormatType(type.GetElementType()!) + "[]";
            }

            if (type.IsGenericType)
            {
                var definition = type.GetGenericTypeDefinition().FullName ?? type.Name;
                var tick = definition.IndexOf('`', StringComparison.Ordinal);
                var name = tick >= 0 ? definition[..tick] : definition;
                var arguments = string.Join(",", type.GetGenericArguments().Select(FormatType));
                return name + "<" + arguments + ">";
            }

            return type.FullName ?? type.Name;
        }
    }

}
