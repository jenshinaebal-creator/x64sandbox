using System;

// ECMA-335 III.3.6 / III.1.5: ceq on floating-point operands compares values,
// not bit patterns, with NaN unordered. -0.0 equals 0.0, NaN never equals NaN,
// and the answer must not depend on where the operand was loaded from.
struct Holder
{
    public double d;
    public float f;
}

static class Program
{
    static Holder zero = new Holder { d = 0.0, f = 0.0f };
    static Holder neg = new Holder { d = -0.0, f = -0.0f };

    static double NegZero() => BitConverter.Int64BitsToDouble(unchecked((long)0x8000000000000000));

    static int Main()
    {
        double a = 0.0, b = NegZero();
        bool zeroEq = a == b;
        double half = 0.5, one = 1.0;
        bool sameEq = half + half == one;

        double n1 = double.NaN, n2 = double.NaN;
        bool nanEq = n1 == n2;
        bool nanNe = n1 != n2;
        bool nanR4 = float.NaN == float.NaN;

        float f1 = 0.0f, f2 = -0.0f;
        bool fzeroEq = f1 == f2;

        float[] fa = { 0.0f, -0.0f, float.NaN };
        bool arrZero = fa[0] == fa[1];
        bool arrNan = fa[2] == fa[2];

        bool fieldZero = zero.d == neg.d;
        bool fieldFZero = zero.f == neg.f;
        bool inf = double.PositiveInfinity == double.PositiveInfinity;

        Console.WriteLine("zeroEq=" + zeroEq + " sameEq=" + sameEq + " nanEq=" + nanEq +
                          " nanNe=" + nanNe + " nanR4=" + nanR4);
        Console.WriteLine("fzeroEq=" + fzeroEq + " arrZero=" + arrZero +
                          " arrNan=" + arrNan + " fieldZero=" + fieldZero +
                          " fieldFZero=" + fieldFZero + " inf=" + inf);

        bool ok = zeroEq && sameEq && !nanEq && nanNe && !nanR4 && fzeroEq && arrZero &&
                  !arrNan && fieldZero && fieldFZero && inf;
        Console.WriteLine(ok ? "fpcompare ok" : "fpcompare FAILED");
        return ok ? 0 : 1;
    }
}
