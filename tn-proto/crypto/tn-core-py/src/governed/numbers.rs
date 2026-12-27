//! Ordinary Python numeric operators retain the signed inputs of the expression.
use super::data::{self, PySource};
use super::dataset::PyDatasetBinding;
use super::inputs::Inputs;
use super::objects::PyGovernance;
use super::{codec, guard};
use pyo3::basic::CompareOp;
use pyo3::exceptions::{PyOverflowError, PyTypeError};
use pyo3::prelude::*;
use pyo3::types::{PyFloat, PyInt};
use serde_json::{Map, Value};

/// An unpublished calculation. Use a workflow or session to publish its result.
#[pyclass(frozen, module = "tn.governed", name = "GovernedNumber")]
pub(super) struct PyNumber {
    pub value: Value,
    pub inputs: Inputs,
}

impl PyNumber {
    fn result(inputs: Inputs, value: &Bound<'_, PyAny>) -> PyResult<Self> {
        let value = codec::to_json(value, 0)?;
        Ok(Self { value, inputs })
    }

    fn pair(inputs: Inputs, values: &Bound<'_, PyAny>) -> PyResult<(Self, Self)> {
        Ok((
            Self::result(inputs.clone(), &values.get_item(0)?)?,
            Self::result(inputs, &values.get_item(1)?)?,
        ))
    }

    fn number<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        // A caught calculation error can decide which value the caller returns.
        super::calculation::observe_field(py, &self.inputs)?;
        self.inputs.check_session()?;
        codec::to_python(py, &self.value)
    }

    fn observed<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        super::calculation::observe(py, &self.inputs)?;
        self.inputs.check_session()?;
        codec::to_python(py, &self.value)
    }

    fn operand<'py>(inputs: &mut Inputs, other: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        if let Ok(number) = other.downcast::<Self>() {
            let value = number.get().number(other.py())?;
            inputs.extend(&number.get().inputs)?;
            Ok(value)
        } else if other.is_exact_instance_of::<PyInt>() || other.is_exact_instance_of::<PyFloat>() {
            codec::to_json(other, 0)?;
            Ok(other.clone())
        } else {
            Err(PyTypeError::new_err(
                "expected an integer, float or governed number",
            ))
        }
    }

    fn operands<'py>(
        &self,
        other: &Bound<'py, PyAny>,
        reverse: bool,
    ) -> PyResult<(Inputs, Bound<'py, PyAny>, Bound<'py, PyAny>)> {
        let mut inputs = self.inputs.clone();
        let a = self.number(other.py())?;
        let b = Self::operand(&mut inputs, other)?;
        Ok(if reverse {
            (inputs, b, a)
        } else {
            (inputs, a, b)
        })
    }

    fn binary<'py>(
        &self,
        other: &Bound<'py, PyAny>,
        reverse: bool,
        calculate: impl FnOnce(&Bound<'py, PyAny>, &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>>,
    ) -> PyResult<Self> {
        guard(|| {
            let (inputs, a, b) = self.operands(other, reverse)?;
            Self::result(inputs, &calculate(&a, &b)?)
        })
    }

    fn multiply<'py>(
        &self,
        other: &Bound<'py, PyAny>,
        reverse: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let py = other.py();
        if let Ok(text) = other.downcast::<super::strings::PyText>() {
            return Ok(Bound::new(py, text.get().repeat_by(self, py, !reverse)?)?.into_any());
        }
        if other.is_exact_instance_of::<pyo3::types::PyString>() {
            let text = super::strings::PyText {
                value: other.extract()?,
                inputs: self.inputs.clone(),
            };
            return Ok(Bound::new(py, text.repeat_by(self, py, false)?)?.into_any());
        }
        let number = self.binary(other, reverse, |a, b| a.mul(b))?;
        Ok(Bound::new(py, number)?.into_any())
    }

    fn unary(&self, py: Python<'_>, method: &str) -> PyResult<Self> {
        Self::result(self.inputs.clone(), &self.number(py)?.call_method0(method)?)
    }

    fn component(&self, py: Python<'_>, name: &str) -> PyResult<Self> {
        Self::result(self.inputs.clone(), &self.number(py)?.getattr(name)?)
    }

    fn quotient_remainder(
        &self,
        other: &Bound<'_, PyAny>,
        reverse: bool,
    ) -> PyResult<(Self, Self)> {
        let (inputs, a, b) = self.operands(other, reverse)?;
        Self::pair(inputs, &a.divmod(&b)?)
    }

    fn power<'py>(
        &self,
        other: &Bound<'py, PyAny>,
        modulus: Option<&Bound<'py, PyAny>>,
        reverse: bool,
    ) -> PyResult<Self> {
        let (mut inputs, base, exponent) = self.operands(other, reverse)?;
        let modulus = modulus.map(|m| Self::operand(&mut inputs, m)).transpose()?;
        // Nonmodular integer powers can allocate far beyond the JSON integer range.
        if modulus.is_none()
            && base.is_exact_instance_of::<PyInt>()
            && exponent.is_exact_instance_of::<PyInt>()
            && exponent.ge(64)?
            && base.abs()?.gt(1)?
        {
            return Err(PyOverflowError::new_err(
                "governed integer power exceeds 64 bits",
            ));
        }
        Self::result(inputs, &base.pow(&exponent, modulus)?)
    }
}

fn left_shift<'py>(
    value: &Bound<'py, PyAny>,
    count: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    if value.is_exact_instance_of::<PyInt>()
        && count.is_exact_instance_of::<PyInt>()
        && count.ge(64)?
        && value.is_truthy()?
    {
        return Err(PyOverflowError::new_err(
            "governed integer shift exceeds 64 bits",
        ));
    }
    value.lshift(count)
}

#[pymethods]
impl PyNumber {
    fn __add__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, false, |a, b| a.add(b))
    }
    fn __radd__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, true, |a, b| a.add(b))
    }
    fn __sub__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, false, |a, b| a.sub(b))
    }
    fn __rsub__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, true, |a, b| a.sub(b))
    }
    fn __mul__<'py>(&self, other: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        self.multiply(other, false)
    }
    fn __rmul__<'py>(&self, other: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        self.multiply(other, true)
    }
    fn __truediv__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, false, |a, b| a.div(b))
    }
    fn __rtruediv__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, true, |a, b| a.div(b))
    }
    fn __floordiv__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, false, |a, b| a.floor_div(b))
    }
    fn __rfloordiv__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, true, |a, b| a.floor_div(b))
    }
    fn __mod__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, false, |a, b| a.rem(b))
    }
    fn __rmod__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, true, |a, b| a.rem(b))
    }
    fn __and__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, false, |a, b| a.bitand(b))
    }
    fn __rand__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, true, |a, b| a.bitand(b))
    }
    fn __or__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, false, |a, b| a.bitor(b))
    }
    fn __ror__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, true, |a, b| a.bitor(b))
    }
    fn __xor__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, false, |a, b| a.bitxor(b))
    }
    fn __rxor__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, true, |a, b| a.bitxor(b))
    }
    fn __lshift__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, false, left_shift)
    }
    fn __rlshift__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, true, left_shift)
    }
    fn __rshift__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, false, |a, b| a.rshift(b))
    }
    fn __rrshift__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, true, |a, b| a.rshift(b))
    }
    fn __pow__<'py>(
        &self,
        other: &Bound<'py, PyAny>,
        modulus: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Self> {
        self.power(other, modulus, false)
    }
    fn __rpow__<'py>(
        &self,
        other: &Bound<'py, PyAny>,
        modulus: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Self> {
        self.power(other, modulus, true)
    }
    fn __divmod__(&self, other: &Bound<'_, PyAny>) -> PyResult<(Self, Self)> {
        self.quotient_remainder(other, false)
    }
    fn __rdivmod__(&self, other: &Bound<'_, PyAny>) -> PyResult<(Self, Self)> {
        self.quotient_remainder(other, true)
    }
    fn __invert__(&self, py: Python<'_>) -> PyResult<Self> {
        let value = self.number(py)?;
        if !value.is_exact_instance_of::<PyInt>() {
            return Err(PyTypeError::new_err(
                "bitwise inversion requires an integer",
            ));
        }
        Self::result(self.inputs.clone(), &value.call_method0("__invert__")?)
    }
    #[pyo3(signature = (ndigits=None))]
    fn __round__(&self, py: Python<'_>, ndigits: Option<&Bound<'_, PyAny>>) -> PyResult<Self> {
        let Some(digits) = ndigits else {
            return self.unary(py, "__round__");
        };
        self.binary(digits, false, |value, digits| {
            // Every supported integer rounds to zero at this precision.
            if value.is_exact_instance_of::<PyInt>()
                && digits.is_exact_instance_of::<PyInt>()
                && digits.lt(-20)?
            {
                return value.call_method1("__round__", (-20,));
            }
            value.call_method1("__round__", (digits,))
        })
    }
    fn __pos__(&self, py: Python<'_>) -> PyResult<Self> {
        self.unary(py, "__pos__")
    }
    fn __neg__(&self, py: Python<'_>) -> PyResult<Self> {
        self.unary(py, "__neg__")
    }
    fn __abs__(&self, py: Python<'_>) -> PyResult<Self> {
        self.unary(py, "__abs__")
    }
    fn __ceil__(&self, py: Python<'_>) -> PyResult<Self> {
        self.unary(py, "__ceil__")
    }
    fn __floor__(&self, py: Python<'_>) -> PyResult<Self> {
        self.unary(py, "__floor__")
    }
    fn __trunc__(&self, py: Python<'_>) -> PyResult<Self> {
        self.unary(py, "__trunc__")
    }
    fn bit_length(&self, py: Python<'_>) -> PyResult<Self> {
        self.unary(py, "bit_length")
    }
    fn bit_count(&self, py: Python<'_>) -> PyResult<Self> {
        self.unary(py, "bit_count")
    }
    fn conjugate(&self, py: Python<'_>) -> PyResult<Self> {
        self.unary(py, "conjugate")
    }
    #[getter]
    fn real(&self, py: Python<'_>) -> PyResult<Self> {
        self.component(py, "real")
    }
    #[getter]
    fn imag(&self, py: Python<'_>) -> PyResult<Self> {
        self.component(py, "imag")
    }
    #[getter]
    fn numerator(&self, py: Python<'_>) -> PyResult<Self> {
        self.component(py, "numerator")
    }
    #[getter]
    fn denominator(&self, py: Python<'_>) -> PyResult<Self> {
        self.component(py, "denominator")
    }
    fn as_integer_ratio(&self, py: Python<'_>) -> PyResult<(Self, Self)> {
        Self::pair(
            self.inputs.clone(),
            &self.number(py)?.call_method0("as_integer_ratio")?,
        )
    }
    fn is_integer(&self, py: Python<'_>) -> PyResult<bool> {
        let value = self.observed(py)?;
        Ok(value.is_exact_instance_of::<PyInt>()
            || value.call_method0("is_integer")?.is_truthy()?)
    }
    fn __int__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        self.observed(py)?.call_method0("__int__")
    }
    fn __index__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let value = self.observed(py)?;
        if !value.is_exact_instance_of::<PyInt>() {
            return Err(PyTypeError::new_err("an index requires an integer"));
        }
        Ok(value)
    }
    fn __float__(&self, py: Python<'_>) -> PyResult<f64> {
        self.observed(py)?.extract()
    }
    fn __format__(&self, py: Python<'_>, spec: &str) -> PyResult<String> {
        self.observed(py)?
            .call_method1("__format__", (spec,))?
            .extract()
    }
    fn __bool__(&self, py: Python<'_>) -> PyResult<bool> {
        self.observed(py)?.is_truthy()
    }
    fn __richcmp__(&self, other: &Bound<'_, PyAny>, op: CompareOp) -> PyResult<bool> {
        guard(|| {
            let left = self.observed(other.py())?;
            let right = Self::operand(&mut self.inputs.clone(), other)?;
            left.rich_compare(&right, op)?.is_truthy()
        })
    }
    fn __str__(&self, py: Python<'_>) -> PyResult<String> {
        if !super::calculation::observe_field(py, &self.inputs)? {
            return Ok(self.__repr__().to_owned());
        }
        self.inputs.check_session()?;
        codec::to_python(py, &self.value)?.str()?.extract()
    }
    fn __repr__(&self) -> &'static str {
        "GovernedNumber(...)"
    }

    #[getter]
    fn sources(&self) -> PyResult<Vec<PySource>> {
        Ok(data::sources(&self.inputs.derive(None, &Map::new())?))
    }
    #[getter]
    fn policies(&self) -> PyResult<Vec<PyGovernance>> {
        data::policies(&self.inputs.derive(None, &Map::new())?)
    }
    #[getter]
    fn dataset_bindings(&self) -> PyResult<Vec<PyDatasetBinding>> {
        data::dataset_bindings(&self.inputs.derive(None, &Map::new())?)
    }
}
