//! Text expressions keep their signed inputs until a workflow publishes them.
use super::data::{self, PySource};
use super::dataset::PyDatasetBinding;
use super::inputs::Inputs;
use super::numbers::PyNumber;
use super::objects::PyGovernance;
use super::{calculation, codec};
use pyo3::basic::CompareOp;
use pyo3::exceptions::{PyOverflowError, PyTypeError};
use pyo3::prelude::*;
use pyo3::types::{PyInt, PySlice, PyString, PyTuple};
use serde_json::Map;

#[pyclass(frozen, module = "tn.governed", name = "GovernedString")]
pub(super) struct PyText {
    pub value: String,
    pub inputs: Inputs,
}

impl PyText {
    fn text<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyString>> {
        calculation::observe_field(py, &self.inputs)?;
        self.inputs.check_session()?;
        Ok(PyString::new(py, &self.value))
    }

    fn arg<'py>(inputs: &mut Inputs, arg: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        if let Ok(text) = arg.downcast::<Self>() {
            let value = text.get().text(arg.py())?;
            inputs.extend(&text.get().inputs)?;
            return Ok(value.into_any());
        }
        if let Ok(number) = arg.downcast::<PyNumber>() {
            let number = number.get();
            calculation::observe_field(arg.py(), &number.inputs)?;
            inputs.extend(&number.inputs)?;
            return codec::to_python(arg.py(), &number.value);
        }
        if arg.is_exact_instance_of::<PyInt>()
            || arg.is_exact_instance_of::<PyString>()
            || arg.is_none()
        {
            return Ok(arg.clone());
        }
        Err(PyTypeError::new_err("expected text or an integer argument"))
    }

    fn check_expansion(&self, operation: &str, args: &[Bound<'_, PyAny>]) -> PyResult<()> {
        let limit = super::expressions::MAX_EXPANSION;
        let width = |index: usize| -> usize {
            args.get(index)
                .and_then(|a| a.extract::<u64>().ok())
                .unwrap_or_default() as usize
        };
        let bytes = match operation {
            "__mul__" => self.value.len().saturating_mul(width(0)),
            "__add__" => self
                .value
                .len()
                .saturating_add(args[0].extract::<String>().map_or(0, |s| s.len())),
            "center" | "ljust" | "rjust" | "zfill" => {
                let fill = args.get(1).and_then(|a| a.extract::<String>().ok());
                let padding = width(0).saturating_sub(self.value.chars().count());
                self.value
                    .len()
                    .saturating_add(padding.saturating_mul(fill.as_ref().map_or(1, String::len)))
            }
            "expandtabs" => self.value.matches('\t').count().saturating_mul(width(0)),
            "replace" if args.len() >= 2 => {
                let (Ok(old), Ok(new)) = (args[0].extract::<String>(), args[1].extract::<String>())
                else {
                    return Ok(());
                };
                let growth = new.len().saturating_sub(old.len());
                let max = args
                    .get(2)
                    .and_then(|a| a.extract::<usize>().ok())
                    .unwrap_or(usize::MAX);
                let count = self.value.matches(&old).take(max).count();
                self.value
                    .len()
                    .saturating_add(growth.saturating_mul(count))
            }
            _ => return Ok(()),
        };
        if bytes > limit {
            return Err(PyOverflowError::new_err(
                "expanded text exceeds the 64 MiB calculation budget",
            ));
        }
        Ok(())
    }

    pub(super) fn repeat_by(
        &self,
        number: &PyNumber,
        py: Python<'_>,
        first: bool,
    ) -> PyResult<Self> {
        calculation::observe_field(py, &number.inputs)?;
        let text = self.text(py)?;
        let (mut inputs, next) = if first {
            (number.inputs.clone(), &self.inputs)
        } else {
            (self.inputs.clone(), &number.inputs)
        };
        inputs.extend(next)?;
        let count = codec::to_python(py, &number.value)?;
        self.check_expansion("__mul__", std::slice::from_ref(&count))?;
        let result = text.call_method1("__mul__", (count,))?;
        Ok(Self {
            inputs,
            value: result.extract()?,
        })
    }

    fn transform<'py>(
        &self,
        name: &str,
        args: &Bound<'py, PyTuple>,
    ) -> PyResult<(Inputs, Bound<'py, PyAny>)> {
        let text = self.text(args.py())?;
        let mut inputs = self.inputs.clone();
        let values = args
            .iter()
            .map(|v| Self::arg(&mut inputs, &v))
            .collect::<PyResult<Vec<_>>>()?;
        self.check_expansion(name, &values)?;
        let result = text.call_method1(name, PyTuple::new(args.py(), values)?)?;
        Ok((inputs, result))
    }

    fn combine(&self, other: &Bound<'_, PyAny>, method: &str, reverse: bool) -> PyResult<Self> {
        let text = self.text(other.py())?;
        let mut inputs = self.inputs.clone();
        let arg = Self::arg(&mut inputs, other)?;
        self.check_expansion(method, std::slice::from_ref(&arg))?;
        let result = if reverse {
            arg.call_method1(method, (text,))?
        } else {
            text.call_method1(method, (arg,))?
        };
        Ok(Self {
            inputs,
            value: result.extract()?,
        })
    }

    fn slice<'py>(inputs: &mut Inputs, key: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        if !key.is_instance_of::<PySlice>() {
            return Self::arg(inputs, key);
        }
        let start = Self::arg(inputs, &key.getattr("start")?)?;
        let stop = Self::arg(inputs, &key.getattr("stop")?)?;
        let step = Self::arg(inputs, &key.getattr("step")?)?;
        key.py().get_type::<PySlice>().call1((start, stop, step))
    }
}

macro_rules! string_methods {
    (text: [$($text:ident),*], numeric: [$($numeric:ident),*], scoped: [$($scoped:ident),*], $($operators:item)*) => {
        #[pymethods]
        impl PyText {
            $(
                #[pyo3(signature = (*args))]
                fn $text(&self, args: &Bound<'_, PyTuple>) -> PyResult<Self> {
                    let (inputs, result) = self.transform(stringify!($text), args)?;
                    Ok(Self { inputs, value: result.extract()? })
                }
            )*
            $(
                #[pyo3(signature = (*args))]
                fn $numeric(&self, args: &Bound<'_, PyTuple>) -> PyResult<PyNumber> {
                    let (inputs, result) = self.transform(stringify!($numeric), args)?;
                    Ok(PyNumber { inputs, value: codec::to_json(&result, 0)? })
                }
            )*
            $(
                #[pyo3(signature = (*args))]
                fn $scoped<'py>(&self, args: &Bound<'py, PyTuple>) -> PyResult<Bound<'py, PyAny>> {
                    calculation::observe(args.py(), &self.inputs)?;
                    let (_, result) = self.transform(stringify!($scoped), args)?;
                    Ok(result)
                }
            )*
            $($operators)*
        }
    }
}

string_methods! {
    text: [capitalize, casefold, lower, upper, swapcase, title, strip, lstrip, rstrip,
           removeprefix, removesuffix, replace, center, ljust, rjust, zfill, expandtabs],
    numeric: [count, find, index, rfind, rindex],
    scoped: [startswith, endswith, split, rsplit, splitlines, partition, rpartition,
             isalnum, isalpha, isascii, isdecimal, isdigit, isidentifier, islower,
             isnumeric, isprintable, isspace, istitle, isupper],

    fn __getitem__(&self, key: &Bound<'_, PyAny>) -> PyResult<Self> {
        let text = self.text(key.py())?;
        let mut inputs = self.inputs.clone();
        let index = Self::slice(&mut inputs, key)?;
        Ok(Self { inputs, value: text.get_item(index)?.extract()? })
    }

    fn __add__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.combine(other, "__add__", false)
    }

    fn __radd__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.combine(other, "__add__", true)
    }

    fn __mul__(&self, count: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.combine(count, "__mul__", false)
    }

    fn __rmul__(&self, count: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.combine(count, "__mul__", false)
    }

    fn __bool__(&self, py: Python<'_>) -> PyResult<bool> {
        calculation::observe(py, &self.inputs)?;
        Ok(!self.value.is_empty())
    }

    fn __len__(&self, py: Python<'_>) -> PyResult<usize> {
        calculation::observe(py, &self.inputs)?;
        Ok(self.value.chars().count())
    }

    fn __contains__(&self, needle: &Bound<'_, PyAny>) -> PyResult<bool> {
        calculation::observe(needle.py(), &self.inputs)?;
        let needle = Self::arg(&mut self.inputs.clone(), needle)?;
        PyString::new(needle.py(), &self.value).contains(needle)
    }

    fn __richcmp__(&self, other: &Bound<'_, PyAny>, op: CompareOp) -> PyResult<bool> {
        calculation::observe(other.py(), &self.inputs)?;
        let value = Self::arg(&mut self.inputs.clone(), other)?;
        PyString::new(other.py(), &self.value).rich_compare(value, op)?.is_truthy()
    }

    fn __format__(&self, py: Python<'_>, spec: &str) -> PyResult<String> {
        calculation::observe(py, &self.inputs)?;
        PyString::new(py, &self.value).call_method1("__format__", (spec,))?.extract()
    }

    fn __str__(&self, py: Python<'_>) -> PyResult<&str> {
        if calculation::observe_field(py, &self.inputs)? {
            return Ok(&self.value);
        }
        Ok(self.__repr__())
    }

    fn __repr__(&self) -> &'static str {
        "GovernedString(...)"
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
