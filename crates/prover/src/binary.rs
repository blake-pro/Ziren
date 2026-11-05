//! Prove and verify the Blake3 shrink proof and its binary verifier.

use zkm_binary_stark::{
    machine::{public_values::PublicValuesAir, RecursionMachine},
    BinarySchedule,
};
use zkm_pcs::{MachineProof, MachineVerificationError, WhirRing};
use zkm_recursion_circuit::machine::programs::build_binary_program;
use zkm_recursion_core::Instruction;

use crate::*;

impl<C: ZKMProverComponents> ZKMProver<C> {
    /// Prove the compressed recursion statement under the Blake3 WHIR ring.
    pub fn shrink_blake3(
        &self,
        reduced_proof: ZKMReduceProof<CompressedSC>,
        opts: ZKMProverOpts,
    ) -> Result<ZKMReduceProof<ShrinkBlake3SC>, ZKMRecursionProverError> {
        let mut proof = self.shrink_under(&self.shrink_blake3_prover, reduced_proof, opts)?;
        use zkm_pcs::jagged_pcs::jagged::JaggedPcsProofGeneric;
        use zkm_pcs::shard_level::shard_proof::EvaluationProof;
        let shard = &mut proof.proof.jagged_shard_proof;
        let EvaluationProof::Bytes(bytes) = &shard.evaluation_proof else {
            return Err(ZKMRecursionProverError::BinaryStage("missing Blake3 WHIR bundle".into()));
        };
        let bundle =
            JaggedPcsProofGeneric::<zkm_pcs::kb31_blake3::Blake3Mmcs>::from_bytes_for_verification(
                bytes,
            )
            .ok_or_else(|| {
                ZKMRecursionProverError::BinaryStage("invalid Blake3 WHIR bundle".into())
            })?;
        let (rows, padding) = zkm_pcs::jagged::derive_row_and_padding_counts(
            &bundle.packing.column_counts,
            &bundle.packing.offsets,
            bundle.packing.total_values,
        );
        shard.row_counts = vec![rows];
        shard.padding_column_counts = vec![padding];
        shard.padding_row_heights = bundle
            .packing
            .padding_heights
            .iter()
            .map(|round| round.iter().copied().map(KoalaBear::from_usize).collect())
            .collect();
        shard.main_original_commitment =
            ShrinkBlake3SC::digest_felts(&bundle.commit.original_commitment);
        if let Some(preprocessed) = bundle.preceding_commits.first() {
            shard.preprocessed_original_commitment = ShrinkBlake3SC::digest_felts(preprocessed);
            shard.preprocessed_row_counts = bundle.packing.round_counts[0]
                .iter()
                .map(|&(height, _)| KoalaBear::from_usize(height))
                .collect();
        }
        Ok(proof)
    }

    /// Execute the native shrink program and prove its record with the supplied prover.
    pub fn shrink_under<SC, P>(
        &self,
        prover: &P,
        reduced_proof: ZKMReduceProof<CompressedSC>,
        opts: ZKMProverOpts,
    ) -> Result<ZKMReduceProof<SC>, ZKMRecursionProverError>
    where
        SC: StarkGenericConfig<Val = KoalaBear, Challenge = zkm_pcs::InnerChallenge> + WhirRing,
        P: MachineProver<SC, ShrinkAir<KoalaBear>>,
        ShrinkAir<KoalaBear>: zkm_pcs::shard_level::constraint_folder::ShardProvableAir<SC>,
        SC::Challenger: p3_challenger::CanObserve<zkm_pcs::WhirRingCommitment<SC>>,
    {
        let ZKMReduceProof { vk, proof } = reduced_proof;
        let vk_merkle_data = self.make_merkle_proofs(std::slice::from_ref(&vk))?;
        let input = ZKMWrapWitnessValues {
            vks_and_proofs: vec![(vk, *proof.jagged_shard_proof)],
            vk_merkle_data,
        };
        let program = self.shrink_program(&input);
        let mut runtime = RecursionRuntime::<Val<InnerSC>, Challenge<InnerSC>, _>::new(
            program.clone(),
            self.shrink_prover.machine().config().perm.clone(),
        );
        let mut witness_stream = Vec::new();
        Witnessable::<InnerConfig>::write(&input, &mut witness_stream);
        runtime.witness_stream = witness_stream.into();
        runtime.run().map_err(|e| ZKMRecursionProverError::RuntimeError(e.to_string()))?;
        let (pk, vk) = prover.setup(&program);
        let mut challenger = prover.machine().config().challenger();
        let mut batch = prover
            .prove(&pk, vec![runtime.record.clone()], &mut challenger, opts.recursion_opts)
            .map_err(|e| ZKMRecursionProverError::RuntimeError(e.to_string()))?;
        let mut proof = batch.shard_proofs.pop().expect("shrink produces one shard");
        if let Some(jagged) =
            prover.reprove_shrink_shard(&pk, &runtime.record, &opts.recursion_opts)
        {
            proof.jagged_shard_proof = jagged;
        }
        Ok(ZKMReduceProof { vk, proof })
    }

    /// Verify the Blake3 shrink and its recursion public values against the prover's root.
    pub fn verify_shrink_blake3(
        &self,
        proof: &ZKMReduceProof<ShrinkBlake3SC>,
    ) -> Result<(), MachineVerificationError<ShrinkBlake3SC>> {
        let machine = self.shrink_blake3_prover.machine();
        let mut challenger = machine.config().challenger();
        machine.verify(
            &proof.vk,
            &MachineProof::from_shards(vec![proof.proof.clone()]),
            &mut challenger,
        )?;
        if proof.proof.public_values.len() != zkm_recursion_core::air::RECURSIVE_PROOF_NUM_PV_ELTS {
            return Err(MachineVerificationError::InvalidPublicValues(
                "shrink public-value length",
            ));
        }
        let pv: &RecursionPublicValues<_> = proof.proof.public_values.as_slice().borrow();
        if !crate::utils::is_recursion_public_values_valid(self.root_prover.machine().config(), pv)
        {
            return Err(MachineVerificationError::InvalidPublicValues(
                "recursion public values are invalid",
            ));
        }
        if pv.vk_root != self.recursion_vk_root {
            return Err(MachineVerificationError::InvalidPublicValues("vk_root mismatch"));
        }
        Ok(())
    }

    /// The binary stage's witness: the shrink proof under the Blake3 ring
    /// and its key, with a one-key tree for the key.  The program pins the
    /// key's digest, so the tree only gives the witness its shape.
    pub fn binary_witness(
        &self,
        shrink_proof: ZKMReduceProof<ShrinkBlake3SC>,
    ) -> ZKMWrapWitnessValues<ShrinkBlake3SC> {
        let ZKMReduceProof { vk, proof } = shrink_proof;
        let proof = *proof.jagged_shard_proof;
        let digest = zkm_recursion_circuit::blake3_circuit::vk_digest(&vk);
        let (root, tree) = MerkleTree::<KoalaBear, ShrinkBlake3SC>::commit(vec![digest]);
        let (value, merkle_proof) = tree.open(0);
        let vk_merkle_data = ZKMMerkleProofWitnessValues {
            vk_merkle_proofs: vec![merkle_proof],
            values: vec![value],
            root,
        };
        ZKMWrapWitnessValues { vks_and_proofs: vec![(vk, proof)], vk_merkle_data }
    }

    /// The binary stage's program: verifies the shrink proof under the
    /// Blake3 ring, with that proof's key pinned.
    pub fn binary_program(
        &self,
        input: &ZKMWrapWitnessValues<ShrinkBlake3SC>,
    ) -> Arc<RecursionProgram<KoalaBear>> {
        Arc::new(build_binary_program(self.shrink_blake3_prover.machine(), input))
    }

    /// Run the binary stage's program on `input`, returning the program and
    /// its execution record.
    pub fn binary_execute(
        &self,
        input: &ZKMWrapWitnessValues<ShrinkBlake3SC>,
    ) -> Result<
        (Arc<RecursionProgram<KoalaBear>>, ExecutionRecord<KoalaBear>),
        ZKMRecursionProverError,
    > {
        let program = self.binary_program(input);
        let mut runtime = RecursionRuntime::<Val<InnerSC>, Challenge<InnerSC>, _>::new(
            program.clone(),
            self.shrink_prover.machine().config().perm.clone(),
        );
        let mut witness_stream = Vec::new();
        Witnessable::<InnerConfig>::write(input, &mut witness_stream);
        runtime.witness_stream = witness_stream.into();
        runtime.run().map_err(|e| ZKMRecursionProverError::RuntimeError(e.to_string()))?;
        runtime.print_stats();
        Ok((program, runtime.record))
    }

    /// Prove the binary stage: the program that verifies the shrink proof
    /// under the Blake3 ring, proven by the recursion machine over
    /// `GF(2^128)` under Boolean WHIR and Blake3, whose verifier is a
    /// boolean circuit.
    #[instrument(name = "shrink_binary", level = "info", skip_all)]
    pub fn shrink_binary(
        &self,
        shrink_proof: ZKMReduceProof<ShrinkBlake3SC>,
    ) -> Result<BinaryShrinkProof, ZKMRecursionProverError> {
        let input = self.binary_witness(shrink_proof);
        let (program, record) = self.binary_execute(&input)?;
        let machine = self.binary_machine(&program)?;
        let digest = PublicValuesAir::digest(&record);
        let proof = tracing::debug_span!("binary machine prove")
            .in_scope(|| machine.prove(&record))
            .map_err(|e| ZKMRecursionProverError::BinaryStage(e.to_string()))?;
        Ok(BinaryShrinkProof { program, digest, proof })
    }

    /// The binary machine of `program`, with its tables' shapes and the
    /// program's instruction mix reported.
    pub fn binary_machine(
        &self,
        program: &Arc<RecursionProgram<KoalaBear>>,
    ) -> Result<RecursionMachine, ZKMRecursionProverError> {
        let mut mix = std::collections::BTreeMap::new();
        for instruction in program.iter_instructions() {
            let kind = match instruction {
                Instruction::BaseAlu(_) => "BaseAlu",
                Instruction::ExtAlu(_) => "ExtAlu",
                Instruction::Mem(_) => "Mem",
                Instruction::Poseidon2(_) => "Poseidon2",
                Instruction::Select(_) => "Select",
                Instruction::HintBits(_) => "HintBits",
                Instruction::PrefixSumChecks(_) => "PrefixSumChecks",
                Instruction::Print(_) => "Print",
                Instruction::HintExt2Felts(_) => "HintExt2Felts",
                Instruction::Ext2Felts(_) => "Ext2Felts",
                Instruction::CommitPublicValues(_) => "CommitPublicValues",
                Instruction::Hint(_) => "Hint",
                Instruction::Blake3Compress(_) => "Blake3Compress",
                Instruction::FeltLimbs(_) => "FeltLimbs",
            };
            *mix.entry(kind).or_insert(0usize) += 1;
        }
        tracing::info!("binary stage program mix: {mix:?}");
        let machine = tracing::debug_span!("binary machine setup")
            .in_scope(|| RecursionMachine::new(program, &BinarySchedule::default()))
            .map_err(|e| ZKMRecursionProverError::BinaryStage(e.to_string()))?;
        for air in machine.airs() {
            tracing::info!(
                "binary stage table {}: 2^{} rows x {} bits",
                air.name(),
                air.log_height(),
                p3_air::BaseAir::<zkm_binary_stark::F>::width(air)
            );
        }
        Ok(machine)
    }

    /// Verify a proof of the binary stage against the program it names.
    pub fn verify_shrink_binary(
        &self,
        proof: &BinaryShrinkProof,
    ) -> Result<(), ZKMRecursionProverError> {
        let machine = RecursionMachine::new(&proof.program, &BinarySchedule::default())
            .map_err(|e| ZKMRecursionProverError::BinaryStage(e.to_string()))?;
        machine
            .verify(&proof.proof, &proof.digest)
            .map_err(|e| ZKMRecursionProverError::BinaryStage(e.to_string()))
    }
}
