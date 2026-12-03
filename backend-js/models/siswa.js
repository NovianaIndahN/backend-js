const mongoose = require('mongoose');

const siswaSchema = new mongoose.Schema({
    noPendaftaran: { type: String, required: true, unique: true },
    namaLengkap: { type: String, required: true },
    email: { type: String, required: true },
    jurusan: { type: String, required: true },
    password: { type: String, required: true },
    status: { type: String, default: 'Terdaftar' },
    tanggalDaftar: { type: Date, default: Date.now }
});

module.exports = mongoose.model('Siswa', siswaSchema);