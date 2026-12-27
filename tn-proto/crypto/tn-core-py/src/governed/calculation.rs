//! Collect dependencies that ordinary Python control flow would otherwise discard.
//! A context is valid only during one synchronous call, before release decisions.
use super::data::{session, SessionState};
use super::inputs::{Inputs, Output};
use super::{guard, GovernedError};
use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::types::PyTuple;
use std::sync::Mutex;
use std::thread::{self, ThreadId};

#[pyclass(frozen)]
struct Calculation {
    owner: ThreadId,
    session: SessionState,
    reads: Mutex<Reads>,
}

#[derive(Default)]
enum Reads {
    #[default]
    Empty,
    Used(Inputs),
    Invalid,
}

impl Calculation {
    fn record(&self, inputs: &Inputs) -> PyResult<()> {
        if self.owner != thread::current().id() {
            return Err(GovernedError::new_err(
                "run the calculation on its original thread",
            ));
        }
        let mut state = self.reads.lock().map_err(|_| invalid())?;
        let previous = std::mem::replace(&mut *state, Reads::Invalid);
        inputs.same_session(&self.session)?;
        *state = match previous {
            Reads::Invalid => return Err(invalid()),
            Reads::Empty => Reads::Used(inputs.clone()),
            Reads::Used(mut seen) => {
                seen.extend(inputs)?;
                Reads::Used(seen)
            }
        };
        Ok(())
    }

    fn finish(&self) -> PyResult<Option<Inputs>> {
        let mut state = self.reads.lock().map_err(|_| invalid())?;
        match std::mem::replace(&mut *state, Reads::Invalid) {
            Reads::Empty => Ok(None),
            Reads::Used(inputs) => Ok(Some(inputs)),
            Reads::Invalid => Err(invalid()),
        }
    }
}

fn invalid() -> PyErr {
    GovernedError::new_err("calculation is closed or has invalid inputs")
}

fn slot(py: Python<'_>) -> PyResult<&Bound<'_, PyAny>> {
    static VAR: pyo3::sync::GILOnceCell<Py<PyAny>> = pyo3::sync::GILOnceCell::new();
    VAR.get_or_try_init(py, || {
        let var = py
            .import("contextvars")?
            .getattr("ContextVar")?
            .call1(("tn_calculation",))?;
        Ok::<_, PyErr>(var.unbind())
    })
    .map(|var| var.bind(py))
}

fn active(py: Python<'_>) -> PyResult<Option<Bound<'_, Calculation>>> {
    let value = slot(py)?.call_method1("get", (py.None(),))?;
    if value.is_none() {
        return Ok(None);
    }
    Ok(Some(value.downcast_into::<Calculation>()?))
}

pub(super) fn check_release(py: Python<'_>) -> PyResult<()> {
    if active(py)?.is_some() {
        return Err(GovernedError::new_err(
            "a calculation cannot release an intermediate result",
        ));
    }
    Ok(())
}

/// Keep the signed inputs before Python consumes a condition or scalar field.
pub(super) fn observe(py: Python<'_>, inputs: &Inputs) -> PyResult<()> {
    let scope = active(py)?.ok_or_else(|| {
        PyTypeError::new_err("evaluate conditions inside work.release(function, *args)")
    })?;
    scope.get().record(inputs)
}

/// Field presence can itself be the condition in hasattr, getattr, or an identity test.
pub(super) fn observe_field(py: Python<'_>, inputs: &Inputs) -> PyResult<bool> {
    if let Some(scope) = active(py)? {
        scope.get().record(inputs)?;
        return Ok(true);
    }
    Ok(false)
}

/// Explicit plaintext reads still supply their signed object to an active calculation.
pub(super) fn read<T>(
    py: Python<'_>,
    data: &super::data::PyData,
    read: impl FnOnce(&tn_core::governed::DataObject) -> tn_core::Result<T>,
) -> PyResult<T> {
    let scope = active(py)?;
    let current = data.locked()?;
    if let Some(scope) = scope {
        scope.get().record(&Inputs::capture(data, &current)?)?;
    }
    read(&current).map_err(super::to_py)
}

pub(super) fn evaluate<'a>(
    function: &Bound<'_, PyAny>,
    args: &Bound<'_, PyTuple>,
    publisher: &SessionState,
) -> PyResult<Output<'a>> {
    let py = function.py();
    session(publisher)?;
    if py
        .import("inspect")?
        .call_method1("iscoroutinefunction", (function,))?
        .is_truthy()?
    {
        return Err(PyTypeError::new_err("expected a synchronous calculation"));
    }
    let var = slot(py)?;
    let scope = Bound::new(
        py,
        Calculation {
            owner: thread::current().id(),
            session: publisher.clone(),
            reads: Mutex::new(Reads::Empty),
        },
    )?;
    let token = var.call_method1("set", (&scope,))?;
    let result = guard(|| function.call1(args));
    let reads = scope.get().finish();
    var.call_method1("reset", (token,))?;
    Output::calculated(&result?, reads?)
}
