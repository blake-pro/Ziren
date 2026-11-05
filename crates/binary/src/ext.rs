//! KoalaBear's quintic extension over bits.

use core::array;

use p3_air::AirBuilder;
use p3_field::PrimeCharacteristicRing;

use crate::machine::bits::request_mul;
use crate::machine_builder::MachineBuilder;
use crate::word::{
    bits_le, constant_bits, eval_add, eval_diff, eval_reduce, eval_sum, exprs, fill_add, fill_diff,
    fill_reduce, fill_sum, shifted, AddCols, DiffCols, ReduceCols, SumCols, Word, KB_BITS,
    KB_PRIME, NUM_ADD_COLS,
};
use crate::BinaryBase;

/// Words of an extension element.
pub const EXT_DEGREE: usize = zkm_recursion_core::runtime::D;

/// Nine monomials can occur in the product. Reduce each using x^5 = 1 - x^2.
const FOLD: [[i8; 9]; EXT_DEGREE] = [
    [1, 0, 0, 0, 0, 1, 0, 0, -1],
    [0, 1, 0, 0, 0, 0, 1, 0, 0],
    [0, 0, 1, 0, 0, -1, 0, 1, 1],
    [0, 0, 0, 1, 0, 0, -1, 0, 1],
    [0, 0, 0, 0, 1, 0, 0, -1, 0],
];

const TERMS: usize = 6;
const OFFSET: u64 = 4 * KB_PRIME as u64;
const SUM_BITS: usize = 35;
const QUOTIENT_BITS: usize = 4;

/// An extension element as words.
pub type ExtWord<T> = [Word<T>; EXT_DEGREE];

/// The bits of an extension element as expressions.
pub type ExtExprs<AB> = [[<AB as AirBuilder>::Expr; KB_BITS]; EXT_DEGREE];

/// The witness of an extension addition: one word addition per coefficient.
pub type ExtAddCols<T> = [AddCols<T>; EXT_DEGREE];

/// Columns of [`ExtAddCols`].
pub const NUM_EXT_ADD_COLS: usize = EXT_DEGREE * NUM_ADD_COLS;

/// The bits of `w` as expressions.
#[must_use]
pub fn ext_exprs<AB: AirBuilder>(w: &ExtWord<AB::Var>) -> ExtExprs<AB> {
    array::from_fn(|k| exprs::<AB, KB_BITS>(&w[k]))
}

/// Constrain `cols[k].out = a_k + b_k mod p` for every coefficient.
pub fn eval_ext_add<AB: AirBuilder>(
    builder: &mut AB,
    a: &ExtExprs<AB>,
    b: &ExtExprs<AB>,
    cols: &ExtAddCols<AB::Var>,
) {
    for k in 0..EXT_DEGREE {
        eval_add(builder, &a[k], &b[k], &cols[k]);
    }
}

/// The witness of [`eval_ext_add`], written as bits.
pub fn fill_ext_add(a: [u32; EXT_DEGREE], b: [u32; EXT_DEGREE], cols: &mut ExtAddCols<u8>) {
    for k in 0..EXT_DEGREE {
        fill_add(a[k], b[k], &mut cols[k]);
    }
}

/// A coefficient sum and its reduction modulo the KoalaBear prime.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
struct CoefficientCols<T> {
    positive: SumCols<T, TERMS, SUM_BITS>,
    negative: SumCols<T, { TERMS - 1 }, SUM_BITS>,
    diff: DiffCols<T, SUM_BITS>,
    reduce: ReduceCols<T, QUOTIENT_BITS, SUM_BITS>,
}

/// The 25 modular word products and five folded coefficients.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct ExtMulCols<T> {
    products: [Word<T>; EXT_MUL_REQUESTS],
    coefficients: [CoefficientCols<T>; EXT_DEGREE],
}

impl<T> ExtMulCols<T> {
    /// Return the reduced output of the indexed coefficient.
    pub fn output(&self, index: usize) -> &Word<T> {
        &self.coefficients[index].reduce.out
    }
}

/// Columns of [`ExtMulCols`].
pub const NUM_EXT_MUL_COLS: usize = core::mem::size_of::<ExtMulCols<u8>>();

/// Modular word multiplications requested for each extension multiplication.
pub const EXT_MUL_REQUESTS: usize = EXT_DEGREE * EXT_DEGREE;

/// Gather the products of one sign in deterministic monomial order.
fn terms<T: Clone>(
    products: &[T; EXT_MUL_REQUESTS],
    coefficient: usize,
    sign: i8,
    zero: T,
) -> [T; TERMS] {
    let mut selected = products
        .iter()
        .enumerate()
        .filter(|(index, _)| FOLD[coefficient][index / EXT_DEGREE + index % EXT_DEGREE] == sign);
    array::from_fn(|_| {
        selected.next().map(|(_, value)| value.clone()).unwrap_or_else(|| zero.clone())
    })
}

/// Constrain the modular word products and fold them into an extension element.
pub fn eval_ext_mul<AB: MachineBuilder<F: BinaryBase>>(
    builder: &mut AB,
    a: &ExtExprs<AB>,
    b: &ExtExprs<AB>,
    cols: &ExtMulCols<AB::Var>,
    active: AB::Expr,
) {
    let products: [[AB::Expr; SUM_BITS]; EXT_MUL_REQUESTS] = array::from_fn(|index| {
        let word = &cols.products[index];
        for bit in word {
            builder.assert_bool(*bit);
        }
        let product = exprs::<AB, KB_BITS>(word);
        request_mul(
            builder,
            &a[index / EXT_DEGREE],
            &b[index % EXT_DEGREE],
            &product,
            active.clone(),
        );
        shifted::<AB, SUM_BITS>(&product, 0)
    });
    for (index, coefficient) in cols.coefficients.iter().enumerate() {
        let zero = array::from_fn(|_| AB::Expr::ZERO);
        let positive = terms(&products, index, 1, zero.clone());
        let negative = terms(&products, index, -1, zero);
        let plus_offset: [_; TERMS + 1] = array::from_fn(|i| {
            positive.get(i).cloned().unwrap_or_else(|| constant_bits::<AB, SUM_BITS>(OFFSET))
        });
        let positive =
            eval_sum::<AB, TERMS, SUM_BITS>(builder, &plus_offset, &coefficient.positive);
        let negative =
            eval_sum::<AB, { TERMS - 1 }, SUM_BITS>(builder, &negative, &coefficient.negative);
        let diff = eval_diff(builder, &positive, &negative, &coefficient.diff);
        eval_reduce(builder, &diff, &coefficient.reduce);
    }
}

/// Populate the products, their lookup requests and the reduced coefficients.
pub fn fill_ext_mul(
    a: [u32; EXT_DEGREE],
    b: [u32; EXT_DEGREE],
    cols: &mut ExtMulCols<u8>,
    requests: &mut Vec<(u32, u32)>,
) -> [u32; EXT_DEGREE] {
    let products = array::from_fn(|index| {
        let x = a[index / EXT_DEGREE];
        let y = b[index % EXT_DEGREE];
        let product = u64::from(x) * u64::from(y) % u64::from(KB_PRIME);
        cols.products[index] = bits_le::<KB_BITS>(product);
        requests.push((x, y));
        u128::from(product)
    });
    array::from_fn(|index| {
        let coefficient = &mut cols.coefficients[index];
        let positive = terms(&products, index, 1, 0);
        let negative = terms(&products, index, -1, 0);
        let plus_offset: [_; TERMS + 1] =
            array::from_fn(|i| positive.get(i).copied().unwrap_or(u128::from(OFFSET)));
        let positive = fill_sum::<TERMS, SUM_BITS>(&plus_offset, &mut coefficient.positive);
        let negative = fill_sum::<{ TERMS - 1 }, SUM_BITS>(&negative, &mut coefficient.negative);
        let diff = fill_diff(positive, negative, &mut coefficient.diff);
        fill_reduce(diff, &mut coefficient.reduce)
    })
}

/// Multiply two extension elements by folding their schoolbook product.
#[must_use]
pub fn ext_mul(a: [u32; EXT_DEGREE], b: [u32; EXT_DEGREE]) -> [u32; EXT_DEGREE] {
    let products = array::from_fn(|index| {
        i128::from(a[index / EXT_DEGREE]) * i128::from(b[index % EXT_DEGREE])
    });
    array::from_fn(|index| {
        let positive: i128 = terms(&products, index, 1, 0).into_iter().sum();
        let negative: i128 = terms(&products, index, -1, 0).into_iter().sum();
        (positive - negative).rem_euclid(i128::from(KB_PRIME)) as u32
    })
}

#[cfg(test)]
mod tests {
    use p3_field::extension::QuinticTrinomialExtensionField;
    use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32};
    use p3_koala_bear::KoalaBear;

    use super::*;

    type EF = QuinticTrinomialExtensionField<KoalaBear>;

    fn element(words: [u32; EXT_DEGREE]) -> EF {
        EF::from_basis_coefficients_fn(|k| KoalaBear::from_u32(words[k]))
    }

    fn words(e: EF) -> [u32; EXT_DEGREE] {
        let coefficients: &[KoalaBear] = e.as_basis_coefficients_slice();
        array::from_fn(|k| coefficients[k].as_canonical_u32())
    }

    /// The bit witness of a product agrees with the field's own multiply.
    #[test]
    fn ext_mul_matches_the_field() {
        let mut cols: Box<ExtMulCols<u8>> = Box::new(unsafe { core::mem::zeroed() });
        let samples = [
            ([1, 2, 3, 4, 5], [5, 6, 7, 8, 9]),
            ([0x7eff_ffff; EXT_DEGREE], [0x7f00_0000; EXT_DEGREE]),
            ([0x1234_5678, 0, 0x0fed_cba9, 1, 0], [0x7000_0001, 0x0ff0_0ff0, 7, 0x7eff_fffe, 11]),
        ];
        for (a, b) in samples {
            let expected = words(element(a) * element(b));
            assert_eq!(ext_mul(a, b), expected);
            let mut requests = Vec::new();
            assert_eq!(fill_ext_mul(a, b, &mut cols, &mut requests), expected);
            assert_eq!(requests.len(), EXT_MUL_REQUESTS);
            for coefficient in &cols.coefficients {
                assert_eq!(coefficient.reduce.lhs, coefficient.reduce.rhs);
            }
        }
    }
}
