using System;
using System.Globalization;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace FermionDotNet
{
    // Fermion's managed helper. Fermion's .NET agent loads this assembly into
    // the target through the runtime already running there, then calls one of
    // the two entry points below. The entry point publishes two native function
    // pointers into a small buffer (the "slot") the agent allocated:
    //
    //   slot[0] -> Query(IntPtr utf16Request) : IntPtr utf16Response
    //   slot[1] -> Free(IntPtr utf16Response)
    //
    // The agent then drives everything by calling Query with a UTF-16 request
    // string and freeing each response with Free. Keeping both pointers in the
    // slot means the agent never has to call back into managed code to release a
    // string, so responses are never leaked.
    //
    // Scope: Windows, 64-bit targets. This slice answers only "ping"; listing,
    // hooking and value reads are added in later slices, each as a new request
    // verb here and the agent code that calls it.
    public static class Helper
    {
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate IntPtr QueryFn(IntPtr request);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate void FreeFn(IntPtr response);

        // The runtime must not collect the delegates while native code holds
        // pointers to them, so they are kept alive in statics for the process's
        // lifetime (the helper stays loaded until the target exits).
        private static QueryFn _query;
        private static FreeFn _free;

        private const int SlotPointers = 2;

        // Entry for .NET Framework, invoked via
        // ICLRRuntimeHost::ExecuteInDefaultAppDomain, whose target must be
        // `static int M(string)`. The argument is the slot address in hex.
        public static int Start(string hexSlot)
        {
            if (string.IsNullOrEmpty(hexSlot)) return 0;
            long addr = long.Parse(hexSlot, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            return Publish(new IntPtr(addr));
        }

        // Entry for modern .NET, invoked via a delegate obtained from
        // load_assembly_and_get_function_pointer. The default delegate shape is
        // `static int M(IntPtr, int)`: the slot address and its size in bytes.
        public static int StartCore(IntPtr slot, int size)
        {
            if (size < SlotPointers * IntPtr.Size) return 0;
            return Publish(slot);
        }

        private static int Publish(IntPtr slot)
        {
            if (slot == IntPtr.Zero) return 0;
            _query = Query;
            _free = Free;
            Marshal.WriteIntPtr(slot, 0, Marshal.GetFunctionPointerForDelegate(_query));
            Marshal.WriteIntPtr(slot, IntPtr.Size, Marshal.GetFunctionPointerForDelegate(_free));
            return 1;
        }

        // resolve|<assembly>|<type>|<metadataToken> -> JIT the method and return
        //   ok | 0x<nativeEntry> | S or I | returnTypeFullName | paramType...
        // The parameter and return type names let the agent decode arguments and
        // the return value at a hook. The address is the method's entry point
        // (a precode stub on modern .NET), which an interceptor can attach to.
        private static string Resolve(string asmName, string typeName, string tokenText)
        {
            var asm = FindAssembly(asmName);
            if (asm == null) return "error|assembly not found: " + asmName;
            Type type = null;
            try { type = asm.GetType(typeName, false); } catch { }
            if (type == null) return "error|type not found: " + typeName;
            int token;
            if (!int.TryParse(tokenText, out token)) return "error|bad token: " + tokenText;
            MethodInfo method = null;
            foreach (var m in type.GetMethods(AllDeclared))
            {
                if (m.MetadataToken == token) { method = m; break; }
            }
            if (method == null) return "error|method not found for token " + token;
            if (method.IsAbstract) return "error|method is abstract (no code)";
            if (method.ContainsGenericParameters) return "error|open generic method cannot be resolved";
            try
            {
                RuntimeHelpers.PrepareMethod(method.MethodHandle);
                IntPtr addr = method.MethodHandle.GetFunctionPointer();
                if (addr == IntPtr.Zero) return "error|no native entry";
                var sb = new StringBuilder();
                sb.Append("ok|0x").Append(addr.ToInt64().ToString("x")).Append('|')
                  .Append(method.IsStatic ? "S" : "I").Append('|')
                  .Append(TypeName(method.ReturnType));
                foreach (var p in method.GetParameters()) sb.Append('|').Append(TypeName(p.ParameterType));
                return sb.ToString();
            }
            catch (Exception e) { return "error|" + e.Message; }
        }

        private static string TypeName(Type t)
        {
            try { return (t.IsByRef ? t.GetElementType() : t).FullName ?? t.Name; }
            catch { return "?"; }
        }

        // typeinfo|<assembly>|<type> -> one line: kind|base|interfaces|attributes
        // kind is class/struct/enum/interface (with abstract/sealed/static for a
        // class); base is the base type's full name; interfaces and attributes
        // are comma-joined simple names (simple names carry no comma).
        private static string TypeInfo(string asmName, string typeName)
        {
            var asm = FindAssembly(asmName);
            if (asm == null) return "error|assembly not found: " + asmName;
            Type type = null;
            try { type = asm.GetType(typeName, false); } catch { }
            if (type == null) return "error|type not found: " + typeName;
            string kind;
            if (type.IsEnum) kind = "enum";
            else if (type.IsValueType) kind = "struct";
            else if (type.IsInterface) kind = "interface";
            else if (type.IsAbstract && type.IsSealed) kind = "static class";
            else if (type.IsAbstract) kind = "abstract class";
            else if (type.IsSealed) kind = "sealed class";
            else kind = "class";
            string baseName = type.BaseType != null ? TypeName(type.BaseType) : "";
            var sb = new StringBuilder();
            sb.Append(kind).Append('|').Append(baseName).Append('|')
              .Append(JoinSimpleNames(SafeInterfaces(type))).Append('|')
              .Append(JoinAttributeNames(type));
            return Clean(sb.ToString());
        }

        private static Type[] SafeInterfaces(Type t) { try { return t.GetInterfaces(); } catch { return new Type[0]; } }

        private static string JoinSimpleNames(Type[] types)
        {
            var sb = new StringBuilder();
            for (int i = 0; i < types.Length; i++)
            {
                try { if (sb.Length > 0) sb.Append(','); sb.Append(types[i].Name); }
                catch { }
            }
            return sb.ToString();
        }

        private static string JoinAttributeNames(Type t)
        {
            var sb = new StringBuilder();
            try
            {
                var data = t.GetCustomAttributesData();
                for (int i = 0; i < data.Count; i++)
                {
                    try { if (sb.Length > 0) sb.Append(','); sb.Append(data[i].AttributeType.Name); }
                    catch { }
                }
            }
            catch { }
            return sb.ToString();
        }

        // statics|<assembly>|<type> -> one line per static field/property read on
        // demand:  name | field|property | declaredType | value
        // Simple values (strings, numbers, bool, char, enum, decimal) are shown
        // as text; other objects are shown as {TypeName}. The value is the last
        // field, so a '|' inside it is preserved; newlines are flattened.
        private static string Statics(string asmName, string typeName)
        {
            var asm = FindAssembly(asmName);
            if (asm == null) return "error|assembly not found: " + asmName;
            Type type = null;
            try { type = asm.GetType(typeName, false); } catch { }
            if (type == null) return "error|type not found: " + typeName;
            var sb = new StringBuilder();
            foreach (var f in type.GetFields(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.DeclaredOnly))
            {
                try
                {
                    if (f.GetCustomAttributes(typeof(CompilerGeneratedAttribute), false).Length > 0) continue;
                    sb.Append(f.Name).Append("|field|").Append(TypeName(f.FieldType)).Append('|').Append(Describe(f.GetValue(null))).Append('\n');
                }
                catch (Exception e) { sb.Append(f.Name).Append("|field|").Append(TypeName(f.FieldType)).Append("|(unreadable: ").Append(Clean(e.Message)).Append(")\n"); }
            }
            foreach (var p in type.GetProperties(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.DeclaredOnly))
            {
                try
                {
                    if (!p.CanRead || p.GetMethod == null || p.GetIndexParameters().Length != 0) continue;
                    sb.Append(p.Name).Append("|property|").Append(TypeName(p.PropertyType)).Append('|').Append(Describe(p.GetValue(null))).Append('\n');
                }
                catch (Exception e) { sb.Append(p.Name).Append("|property|").Append(TypeName(p.PropertyType)).Append("|(unreadable: ").Append(Clean(e.Message)).Append(")\n"); }
            }
            return sb.ToString();
        }

        // fields|<asm>|<type>|<staticMember> -> one level of instance fields of
        // the object currently held by that static field/property:
        //   name | declaredType | value
        // The object is read fresh from the static member each call, so no
        // managed reference is held across calls (safe against GC moves). This
        // is the no-hook path only; reading an object's fields from a live
        // pointer captured at a hook is not done (the pointer can move).
        private static string Fields(string asmName, string typeName, string member)
        {
            var asm = FindAssembly(asmName);
            if (asm == null) return "error|assembly not found: " + asmName;
            Type type = null;
            try { type = asm.GetType(typeName, false); } catch { }
            if (type == null) return "error|type not found: " + typeName;
            object o;
            try
            {
                var f = type.GetField(member, BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.DeclaredOnly);
                if (f != null) o = f.GetValue(null);
                else
                {
                    var p = type.GetProperty(member, BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.DeclaredOnly);
                    if (p == null || !p.CanRead || p.GetIndexParameters().Length != 0) return "error|no readable static member: " + member;
                    o = p.GetValue(null);
                }
            }
            catch (Exception e) { return "error|" + Clean(e.Message); }
            if (o == null) return "error|the member is null";
            var sb = new StringBuilder();
            foreach (var f in o.GetType().GetFields(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance))
            {
                try
                {
                    if (f.GetCustomAttributes(typeof(CompilerGeneratedAttribute), false).Length > 0) continue;
                    sb.Append(f.Name).Append('|').Append(TypeName(f.FieldType)).Append('|').Append(Describe(f.GetValue(o))).Append('\n');
                }
                catch (Exception e) { sb.Append(f.Name).Append('|').Append(TypeName(f.FieldType)).Append("|(unreadable: ").Append(Clean(e.Message)).Append(")\n"); }
            }
            return sb.ToString();
        }

        // A display string for a value. Simple types are shown as text; anything
        // else is shown as its runtime type name so no arbitrary ToString runs.
        private static string Describe(object v)
        {
            if (v == null) return "null";
            Type t = v.GetType();
            if (v is string) return Clean((string)v);
            if (t.IsPrimitive || t.IsEnum || v is decimal || v is DateTime) return Clean(v.ToString());
            return "{" + TypeName(t) + "}";
        }

        private static string Clean(string s)
        {
            if (s == null) return "";
            return s.Replace('\r', ' ').Replace('\n', ' ');
        }

        private static IntPtr Query(IntPtr request)
        {
            string text;
            try
            {
                string req = request == IntPtr.Zero ? "" : Marshal.PtrToStringUni(request);
                text = Dispatch(req ?? "");
            }
            catch (Exception e)
            {
                text = "error|" + e.Message;
            }
            return Marshal.StringToHGlobalUni(text);
        }

        private static void Free(IntPtr response)
        {
            if (response != IntPtr.Zero) Marshal.FreeHGlobal(response);
        }

        // A request is a verb optionally followed by '|'-separated arguments.
        // The response's shape is the verb's own; callers split on '\n' / '|'.
        private static string Dispatch(string req)
        {
            int bar = req.IndexOf('|');
            string verb = bar < 0 ? req : req.Substring(0, bar);
            switch (verb)
            {
                case "ping":
                    // Proves the load-and-call path: runtime version and the
                    // location of the core library the target is running.
                    return "ok|" + Environment.Version + "|" + SafeLocation(typeof(object).Assembly);
                case "assemblies":
                    return Assemblies();
                case "types":
                    return Types(Arg(req, bar, 1));
                case "methods":
                    return Methods(Arg(req, bar, 1), Arg(req, bar, 2));
                case "resolve":
                    return Resolve(Arg(req, bar, 1), Arg(req, bar, 2), Arg(req, bar, 3));
                case "statics":
                    return Statics(Arg(req, bar, 1), Arg(req, bar, 2));
                case "fields":
                    return Fields(Arg(req, bar, 1), Arg(req, bar, 2), Arg(req, bar, 3));
                case "search":
                    return Search(Arg(req, bar, 1), Arg(req, bar, 2));
                case "typeinfo":
                    return TypeInfo(Arg(req, bar, 1), Arg(req, bar, 2));
                default:
                    return "error|unknown request: " + verb;
            }
        }

        // The n-th '|'-separated argument after the verb (1-based), or "".
        private static string Arg(string req, int firstBar, int n)
        {
            if (firstBar < 0) return "";
            var parts = req.Split('|');
            return n < parts.Length ? parts[n] : "";
        }

        // One line per loaded assembly: short name | full name | location.
        // '|' is a safe field separator (it appears in none of these) and '\n'
        // separates lines. Dynamic assemblies have no location and are skipped,
        // since nothing in the target can be hooked or read from them by file.
        private static string Assemblies()
        {
            var sb = new StringBuilder();
            foreach (var asm in AppDomain.CurrentDomain.GetAssemblies())
            {
                try
                {
                    if (asm.IsDynamic) continue;
                    var name = asm.GetName();
                    sb.Append(name.Name).Append('|')
                      .Append(name.FullName).Append('|')
                      .Append(SafeLocation(asm)).Append('\n');
                }
                catch { /* an assembly that won't describe itself is skipped */ }
            }
            return sb.ToString();
        }

        private static string SafeLocation(Assembly asm)
        {
            try { return asm.Location ?? ""; } catch { return ""; }
        }

        // The loaded assembly whose simple name matches, or null.
        private static Assembly FindAssembly(string name)
        {
            foreach (var asm in AppDomain.CurrentDomain.GetAssemblies())
            {
                try { if (!asm.IsDynamic && asm.GetName().Name == name) return asm; }
                catch { }
            }
            return null;
        }

        // GetTypes() throws ReflectionTypeLoadException when some types can't
        // load; keep the ones that did.
        private static Type[] SafeGetTypes(Assembly asm)
        {
            try { return asm.GetTypes(); }
            catch (ReflectionTypeLoadException e)
            {
                var ok = new System.Collections.Generic.List<Type>();
                foreach (var t in e.Types) if (t != null) ok.Add(t);
                return ok.ToArray();
            }
            catch { return new Type[0]; }
        }

        private const BindingFlags AllDeclared =
            BindingFlags.Public | BindingFlags.NonPublic |
            BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;

        private static MethodInfo[] SafeMethods(Type t) { try { return t.GetMethods(AllDeclared); } catch { return new MethodInfo[0]; } }
        private static FieldInfo[] SafeFields(Type t) { try { return t.GetFields(AllDeclared); } catch { return new FieldInfo[0]; } }
        private static PropertyInfo[] SafeProperties(Type t) { try { return t.GetProperties(AllDeclared); } catch { return new PropertyInfo[0]; } }

        private static bool IsGenerated(MemberInfo m)
        {
            try { return m.GetCustomAttributes(typeof(CompilerGeneratedAttribute), false).Length > 0; }
            catch { return false; }
        }

        private const int MaxSearchHits = 500;

        // search|<query>|<depth> -> one match per line across every loaded
        // assembly:  assembly | typeFullName | member | kind | token
        // kind is type/method/field/property; member is empty for a type row.
        // depth is a subset of t(ypes) m(ethods) f(ields) p(roperties); empty
        // means all. The match is a case-insensitive substring of the name.
        // Capped at MaxSearchHits results; only when a further match exists past
        // the cap is a final "|||truncated|0" line appended, so a result set of
        // exactly the cap is not mislabelled as cut.
        private static string Search(string query, string depth)
        {
            if (string.IsNullOrEmpty(query)) return "error|empty query";
            bool all = string.IsNullOrEmpty(depth);
            bool wantT = all || depth.IndexOf('t') >= 0;
            bool wantM = all || depth.IndexOf('m') >= 0;
            bool wantF = all || depth.IndexOf('f') >= 0;
            bool wantP = all || depth.IndexOf('p') >= 0;
            var sb = new StringBuilder();
            int hits = 0;
            bool truncated = false;
            foreach (var asm in AppDomain.CurrentDomain.GetAssemblies())
            {
                if (truncated) break;
                string asmName;
                try { if (asm.IsDynamic) continue; asmName = asm.GetName().Name; }
                catch { continue; }
                foreach (var t in SafeGetTypes(asm))
                {
                    if (truncated) break;
                    string tf;
                    try { tf = t.FullName; } catch { continue; }
                    if (tf == null) continue;
                    if (wantT && tf.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        if (hits >= MaxSearchHits) { truncated = true; break; }
                        sb.Append(asmName).Append('|').Append(tf).Append("||type|").Append(t.MetadataToken).Append('\n');
                        hits++;
                    }
                    if (wantM && (truncated = Emit(sb, asmName, tf, "method", SafeMethods(t), query, ref hits))) break;
                    if (wantF && (truncated = Emit(sb, asmName, tf, "field", SafeFields(t), query, ref hits))) break;
                    if (wantP && (truncated = Emit(sb, asmName, tf, "property", SafeProperties(t), query, ref hits))) break;
                }
            }
            if (truncated) sb.Append("|||truncated|0\n");
            return sb.ToString();
        }

        // Append matching members of one kind; returns true when the cap is hit.
        private static bool Emit(StringBuilder sb, string asmName, string tf, string kind, MemberInfo[] members, string query, ref int hits)
        {
            for (int i = 0; i < members.Length; i++)
            {
                var m = members[i];
                try
                {
                    if (IsGenerated(m)) continue;
                    var prop = m as PropertyInfo;
                    if (prop != null && prop.GetIndexParameters().Length != 0) continue;
                    if (m.Name.IndexOf(query, StringComparison.OrdinalIgnoreCase) < 0) continue;
                    if (hits >= MaxSearchHits) return true;
                    sb.Append(asmName).Append('|').Append(tf).Append('|').Append(m.Name).Append('|').Append(kind).Append('|').Append(m.MetadataToken).Append('\n');
                    hits++;
                }
                catch { }
            }
            return false;
        }

        // types|<assembly> -> one "typeFullName|methodCount" per line. Types with
        // no FullName (open generic parameters and the like) are skipped.
        private static string Types(string asmName)
        {
            var asm = FindAssembly(asmName);
            if (asm == null) return "error|assembly not found: " + asmName;
            var sb = new StringBuilder();
            foreach (var t in SafeGetTypes(asm))
            {
                try
                {
                    if (t.FullName == null) continue;
                    int count = t.GetMethods(AllDeclared).Length;
                    sb.Append(t.FullName).Append('|').Append(count).Append('\n');
                }
                catch { }
            }
            return sb.ToString();
        }

        // methods|<assembly>|<typeFullName> -> one line per declared method:
        //   name | S or I | signature | metadataToken | flags
        // The token identifies the method for a later resolve-and-hook; the
        // native address is not taken here (that would JIT every method). flags
        // (see MethodFlags) tell the UI the modifiers and whether it's hookable.
        private static string Methods(string asmName, string typeName)
        {
            var asm = FindAssembly(asmName);
            if (asm == null) return "error|assembly not found: " + asmName;
            Type type = null;
            try { type = asm.GetType(typeName, false); } catch { }
            if (type == null) return "error|type not found: " + typeName;
            var sb = new StringBuilder();
            foreach (var m in type.GetMethods(AllDeclared))
            {
                try
                {
                    if (m.GetCustomAttributes(typeof(CompilerGeneratedAttribute), false).Length > 0) continue;
                    sb.Append(m.Name).Append('|')
                      .Append(m.IsStatic ? "S" : "I").Append('|')
                      .Append(m.ToString()).Append('|')
                      .Append(m.MetadataToken).Append('|')
                      .Append(MethodFlags(m)).Append('\n');
                }
                catch { }
            }
            return sb.ToString();
        }

        // A compact flag string for a method: h(ookable) v(irtual) a(bstract)
        // g(eneric) y(async). "hookable" matches what Resolve will accept: a
        // concrete, closed method. At least one of h/a/g is always present.
        private static string MethodFlags(MethodInfo m)
        {
            var sb = new StringBuilder(5);
            if (!m.IsAbstract && !m.ContainsGenericParameters) sb.Append('h');
            if (m.IsVirtual && !m.IsFinal) sb.Append('v');
            if (m.IsAbstract) sb.Append('a');
            if (m.IsGenericMethodDefinition || m.ContainsGenericParameters) sb.Append('g');
            try { if (m.GetCustomAttributes(typeof(AsyncStateMachineAttribute), false).Length > 0) sb.Append('y'); }
            catch { }
            return sb.ToString();
        }
    }
}
